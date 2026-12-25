import test from 'node:test';
import assert from 'node:assert/strict';

import {
  installDOMEnv,
  makeJSONResponse,
  MiniEvent,
  MiniCustomEvent,
  flushMicrotasks,
} from './helpers/dom-env.mjs';
import { createT, setLang } from '../dist/js/i18n.js';
import { createStore, createViewScope } from '../dist/js/core/store.js';
import { parseRoute } from '../dist/js/core/router.js';
import { setCSRF } from '../dist/js/api.js';
import {
  setDOMLabels,
  setDOMTranslator,
  closeAllOverlays,
  hasUnsavedChanges,
} from '../dist/js/core/dom.js';
import { setDiffLabels } from '../dist/js/core/diff.js';

import * as overviewView from '../dist/js/views/overview.js';
import * as processesView from '../dist/js/views/processes.js';
import * as topologyView from '../dist/js/views/topology.js';
import * as logsView from '../dist/js/views/logs.js';
import * as sitesView from '../dist/js/views/sites.js';
import * as dockerView from '../dist/js/views/docker.js';
import * as appsView from '../dist/js/views/apps.js';
import * as servicesView from '../dist/js/views/services.js';
import * as databasesView from '../dist/js/views/databases.js';
import * as filesView from '../dist/js/views/files.js';
import * as terminalView from '../dist/js/views/terminal.js';
import * as firewallView from '../dist/js/views/firewall.js';
import * as securityView from '../dist/js/views/security.js';
import * as cronBackupsView from '../dist/js/views/cron-backups.js';
import * as plansView from '../dist/js/views/plans.js';
import * as auditAlertsView from '../dist/js/views/audit-alerts.js';
import * as settingsView from '../dist/js/views/settings.js';

const XSS_CANARY = '<img src=x onerror=alert(1)>';
const NOW_ISO = '2026-12-24T20:00:00Z';

// Track active timers created during each test to guarantee zero leaked intervals/timeouts after dispose().
function createTimerTracker() {
  const origSetInterval = globalThis.setInterval;
  const origClearInterval = globalThis.clearInterval;
  const origSetTimeout = globalThis.setTimeout;
  const origClearTimeout = globalThis.clearTimeout;
  const activeIntervals = new Set();
  const activeTimeouts = new Map();

  globalThis.setInterval = (fn, ms, ...args) => {
    const id = origSetInterval(fn, ms, ...args);
    activeIntervals.add(id);
    return id;
  };
  globalThis.clearInterval = (id) => {
    activeIntervals.delete(id);
    return origClearInterval(id);
  };
  globalThis.setTimeout = (fn, ms, ...args) => {
    let id;
    id = origSetTimeout((...a) => {
      activeTimeouts.delete(id);
      return fn(...a);
    }, ms, ...args);
    activeTimeouts.set(id, Number(ms) || 0);
    return id;
  };
  globalThis.clearTimeout = (id) => {
    activeTimeouts.delete(id);
    return origClearTimeout(id);
  };

  return {
    activeIntervals,
    activeTimeouts,
    longTimeouts() {
      return [...activeTimeouts.values()].filter((ms) => ms > 1500);
    },
    clearAllPending() {
      for (const id of [...activeIntervals]) origClearInterval(id);
      for (const id of [...activeTimeouts.keys()]) origClearTimeout(id);
      activeIntervals.clear();
      activeTimeouts.clear();
    },
    restore() {
      this.clearAllPending();
      globalThis.setInterval = origSetInterval;
      globalThis.clearInterval = origClearInterval;
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
    },
  };
}

function createHarness(opts = {}) {
  const env = installDOMEnv({ language: 'en-US', hash: opts.hash || '#/overview' });
  // Match browser WebSocket static readyState constants on MockWebSocket.
  if (globalThis.WebSocket && globalThis.WebSocket.OPEN === undefined) {
    globalThis.WebSocket.CONNECTING = 0;
    globalThis.WebSocket.OPEN = 1;
    globalThis.WebSocket.CLOSING = 2;
    globalThis.WebSocket.CLOSED = 3;
  }
  const timers = createTimerTracker();
  const lang = opts.lang || 'en';
  setLang(lang);
  const t = createT(lang);
  setDOMTranslator(t);
  setDOMLabels({
    close: t('close'),
    cancel: t('cancel'),
    confirm: t('confirm'),
    copy: t('copy'),
    copied: t('copied'),
    copyFail: t('copyFail'),
    typeToConfirm: t('typeToConfirm'),
    justNow: t('justNow'),
    secAgo: t('secAgo'),
    minAgo: t('minAgo'),
    hourAgo: t('hourAgo'),
    dayAgo: t('dayAgo'),
  });
  setDiffLabels({
    unified: t('diffUnified'),
    split: t('diffSplit'),
    wrap: t('diffWrap'),
    copy: t('diffCopy'),
    empty: t('diffEmpty'),
    fold: t('diffFold'),
    truncated: t('diffTruncated'),
    commands: t('equivCommands'),
    dryRun: t('dryRunBadge'),
  });
  setCSRF('csrf-view-test');

  const root = env.document.createElement('main');
  root.id = 'view-root';
  env.document.getElementById('app').appendChild(root);

  const store = createStore({
    themePref: 'light',
    theme: 'light',
    lang,
    chartRange: '1h',
    auth: { initialized: true, authenticated: true, user: 'admin', role: 'admin', totp_enabled: false },
    counts: {},
    deadman: { active: false },
    version: '1.3.0',
    ...(opts.storeInit || {}),
  });

  const navLog = [];
  const deadmanLog = [];
  const metaLog = [];
  const themePrefLog = [];
  const liveListeners = new Set();
  let refreshCount = 0;

  const makeCtx = (routeStr = '#/overview', extra = {}) => {
    const scope = createViewScope();
    const route = parseRoute(routeStr);
    env.setHashSilently(route.raw);
    return {
      t,
      store,
      route,
      scope,
      navigate: (view, navOpts = {}) => navLog.push({ view, opts: navOpts }),
      refresh: () => { refreshCount++; },
      setDeadman: (dm) => { deadmanLog.push(dm); store.set({ deadman: dm || { active: false } }); },
      setThemePref: (pref) => {
        themePrefLog.push(pref);
        const resolved = pref === 'dark' ? 'dark' : 'light';
        store.set({ themePref: pref, theme: resolved });
        env.window.dispatchEvent(new MiniCustomEvent('keel:theme-change', { detail: { theme: resolved, pref } }));
      },
      updateMeta: (patch) => { metaLog.push(patch); },
      lang: () => lang,
      onLiveMetric: (fn) => {
        liveListeners.add(fn);
        return () => liveListeners.delete(fn);
      },
      isEventsLive: () => Boolean(opts.eventsLive),
      ...extra,
    };
  };

  const emitLiveMetric = (m) => {
    for (const fn of [...liveListeners]) fn(m);
  };

  const dismissAllToasts = () => {
    const tr = env.document.getElementById('toast-root');
    if (!tr) return;
    for (const n of [...tr.children]) n.querySelector('.toast-close')?.click();
  };

  const cleanupAndVerifyZeroLeaks = (ctx) => {
    closeAllOverlays({ restoreFocus: false, immediate: true });
    dismissAllToasts();
    ctx?.scope?.dispose();
    assert.equal(timers.activeIntervals.size, 0, `expected 0 leaked setInterval handles, got ${timers.activeIntervals.size}`);
    const leakedLong = timers.longTimeouts();
    assert.equal(leakedLong.length, 0, `expected 0 leaked >1.5s setTimeout handles, got ${leakedLong.length} (${leakedLong.join(',')})`);
    for (const es of env.eventSources) {
      assert.equal(es.closed, true, `leaked open EventSource: ${es.url}`);
    }
    for (const ws of env.webSockets) {
      assert.equal(ws.closed, true, `leaked open WebSocket: ${ws.url}`);
    }
    for (const ro of env.resizeObservers) {
      assert.equal(ro.disconnected, true, 'leaked connected ResizeObserver');
    }
    assert.equal(hasUnsavedChanges(), false, 'leaked unsaved-changes guard after scope.dispose()');
    timers.clearAllPending();
  };

  const teardown = () => {
    closeAllOverlays({ restoreFocus: false, immediate: true });
    dismissAllToasts();
    timers.restore();
    env.teardown();
  };

  return {
    env,
    root,
    t,
    store,
    navLog,
    deadmanLog,
    metaLog,
    themePrefLog,
    getRefreshCount: () => refreshCount,
    makeCtx,
    emitLiveMetric,
    dismissAllToasts,
    cleanupAndVerifyZeroLeaks,
    teardown,
  };
}

function assertViewInvariants(root, env, { standalone = true, expectXSSRaw = false } = {}) {
  const html = root.innerHTML;
  const text = root.textContent || '';
  assert.ok(text.trim().length > 0, 'view must render non-empty semantic text');
  if (standalone) {
    const h1s = root.querySelectorAll('h1');
    assert.equal(h1s.length, 1, `standalone view must render exact single <h1>, found ${h1s.length}`);
  }
  assert.ok(!/\[object HTML/i.test(html), `found [object HTML...] artifact in rendered HTML`);
  assert.ok(!/\bNaN\b/.test(text), `found NaN artifact in rendered text: ${text.slice(0, 200)}`);
  assert.ok(!/\bundefined\b/.test(text), `found undefined artifact in rendered text: ${text.slice(0, 200)}`);

  // Strict CSP check across view root and active modal root
  const modalRoot = env.document.getElementById('modal-root');
  for (const chunk of [html, modalRoot?.innerHTML || '']) {
    assert.ok(!/\bstyle\s*=\s*["']/i.test(chunk), 'rendered HTML must contain zero inline style= attributes');
    assert.ok(!/\son[a-z]+\s*=\s*["']/i.test(chunk), 'rendered HTML must contain zero inline on*= event attributes');
  }

  // XSS safety: injected <img src=x onerror=alert(1)> must never become an <img> element!
  assert.equal(root.querySelectorAll('img').length, 0, 'injected XSS payload must never parse into an <img> element');
  if (modalRoot) {
    assert.equal(modalRoot.querySelectorAll('img').length, 0, 'modal must never parse injected XSS into <img>');
  }
  if (expectXSSRaw) {
    assert.ok(text.includes('<img src=x onerror=alert(1)>'), 'XSS payload should appear safely escaped as text');
  }
}

function makeRichAPI({ empty = false, fail = false } = {}) {
  const state = {
    requests: [],
    auditVerifyCount: 0,
  };

  const handler = async (url, init = {}) => {
    const method = (init.method || 'GET').toUpperCase();
    const body = typeof init.body === 'string' && (init.body.startsWith('{') || init.body.startsWith('[')) ? JSON.parse(init.body) : init.body;
    state.requests.push({ url, method, body });

    if (fail) {
      return makeJSONResponse({ ok: false, error: { code: 'internal_error', message: 'simulated backend 500' } }, 500);
    }

    // Overview / Dashboard / Doctor / Probes
    if (url.startsWith('/api/v1/dashboard/snapshot') || url === '/api/v1/overview') {
      return makeJSONResponse({
        ok: true,
        data: {
          version: '1.3.0',
          proxy_engine: 'caddy',
          docker_available: true,
          git_enabled: true,
          capabilities: { version: '1.3.0', proxy_engine: 'caddy', docker: true, git_enabled: true, init_system: 'systemd' },
          host: {
            hostname: `node-${XSS_CANARY}`,
            uptime_seconds: 90061,
            cpu_cores: 8,
            cpu_percent: 24.5,
            load1: 0.42,
            load5: 0.35,
            load15: 0.28,
            mem_used_bytes: 2 * 1024 ** 3,
            mem_total_bytes: 8 * 1024 ** 3,
            mem_percent: 25.0,
            disk_used_bytes: 40 * 1024 ** 3,
            disk_total_bytes: 100 * 1024 ** 3,
            disk_percent: 40.0,
            disk_inode_percent: 12,
            os: 'linux',
            arch: 'amd64',
          },
          counts: empty ? { sites: 0, stacks: 0, services: 0, pending_plans: 0, drift: 0 } : { sites: 2, stacks: 1, services: 1, pending_plans: 1, drift: 1 },
          attention: empty ? [] : [
            { code: 'plans.pending', params: { count: '1' }, severity: 'warn', action_route: 'plans?tab=pending' },
            { code: 'stack.unhealthy', params: { name: 'redis', status: 'error' }, severity: 'danger', action_route: 'stacks' },
          ],
          history: empty ? [] : [
            { timestamp: '2026-12-24T19:58:00Z', cpu_percent: 20, mem_percent: 24, net_rx_bps: 1024, net_tx_bps: 512, disk_read_bps: 4096, disk_write_bps: 2048 },
            { timestamp: '2026-12-24T19:59:00Z', cpu_percent: 24.5, mem_percent: 25, net_rx_bps: 2048, net_tx_bps: 1024, disk_read_bps: 8192, disk_write_bps: 4096 },
          ],
          topology: {
            nodes: empty ? [] : [
              { id: 'site:blog', kind: 'site', label: `blog-${XSS_CANARY}`, sub: 'blog.example.com', status: 'ok', route: 'sites' },
              { id: 'stack:redis', kind: 'stack', label: 'redis', sub: 'compose', status: 'warn', route: 'docker', tls_days_left: 12 },
            ],
            edges: empty ? [] : [{ from: 'site:blog', to: 'stack:redis', status: 'ok' }],
          },
          recent_audit: empty ? [] : [
            { timestamp: NOW_ISO, status: 'ok', action: 'site.save', summary: `Saved ${XSS_CANARY}` },
          ],
          deadman: { active: false },
        },
      });
    }
    if (url.startsWith('/api/v1/meta/doctor')) {
      return makeJSONResponse({
        ok: true,
        data: empty
          ? { ready_count: 0, total_count: 0, checks: [] }
          : {
              ready_count: 1,
              total_count: 2,
              checks: [
                { name: 'proxy', status: 'ok', detail: 'caddy 2.8' },
                { name: 'docker', status: 'warn', detail: 'socket missing', install_hint: 'apt install docker.io' },
              ],
            },
      });
    }
    if (url === '/api/v1/probes' && method === 'GET') {
      return makeJSONResponse({
        ok: true,
        data: {
          targets: empty ? [] : [
            {
              target: { id: 'pr-1', name: `api-probe-${XSS_CANARY}`, type: 'http', url_or_addr: 'https://api.example.com/healthz', method: 'GET', expected_status: 200, timeout_seconds: 5, interval_seconds: 60, enabled: true },
              state: 'up',
              samples: 20,
              uptime_pct: 99.5,
              latest: { ok: true, latency_ms: 42, status_code: 200, tls_days_left: 10, timestamp: NOW_ISO },
            },
          ],
        },
      });
    }
    if (url === '/api/v1/probes' && method === 'POST') {
      return makeJSONResponse({ ok: true, data: { id: 'pr-new' } }, 201);
    }
    if (/\/api\/v1\/probes\/[^/]+\/run$/.test(url)) {
      return makeJSONResponse({ ok: true, data: { latest: { ok: true, latency_ms: 18 } } });
    }
    if (/\/api\/v1\/probes\/[^/]+\/history/.test(url)) {
      return makeJSONResponse({
        ok: true,
        data: {
          results: empty ? [] : [
            { timestamp: '2026-12-24T19:59:00Z', ok: true, latency_ms: 35, status_code: 200, error: '' },
            { timestamp: NOW_ISO, ok: false, latency_ms: 120, status_code: 502, error: 'bad gateway' },
          ],
        },
      });
    }
    if (/\/api\/v1\/probes\/[^/]+$/.test(url) && (method === 'PUT' || method === 'DELETE')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }

    // Processes & OS updates
    if (url.startsWith('/api/v1/processes') && !url.endsWith('/signal')) {
      return makeJSONResponse({
        ok: true,
        data: empty ? [] : [
          { pid: 1, name: 'systemd', user: 'root', cpu_percent: 0.1, mem_percent: 0.2, rss_bytes: 1024 * 1024, command: '/sbin/init' },
          { pid: 420, name: `worker-${XSS_CANARY}`, user: 'www-data', cpu_percent: 12.4, mem_percent: 4.5, rss_bytes: 64 * 1024 * 1024, command: '/usr/bin/node server.js' },
          { pid: 2, name: '[kthreadd]', user: 'root', cpu_percent: 0, mem_percent: 0, rss_bytes: 0, command: '[kthreadd]' },
        ],
      });
    }
    if (url.startsWith('/api/v1/system/updates')) {
      return makeJSONResponse({
        ok: true,
        data: empty
          ? { manager: 'apt', pending_count: 0, security_count: 0, packages: [] }
          : { manager: 'apt', pending_count: 2, security_count: 1, packages: [{ name: 'openssl', current_version: '3.0.1', new_version: '3.0.2', security: true }] },
      });
    }
    if (url.startsWith('/api/v1/processes/') && url.endsWith('/signal')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }

    // Topology
    if (url === '/api/v1/topology') {
      return makeJSONResponse({
        ok: true,
        data: empty
          ? { nodes: [], edges: [] }
          : {
              nodes: [
                { id: 'dom:blog', kind: 'domain', label: 'blog.example.com', sub: 'HTTPS', status: 'ok', route: 'sites' },
                { id: 'stack:app', kind: 'stack', label: `app-${XSS_CANARY}`, sub: 'compose', status: 'warn', route: 'docker', tls_days_left: 14 },
              ],
              edges: [{ from: 'dom:blog', to: 'stack:app', status: 'ok' }],
            },
      });
    }

    // Logs
    if (url === '/api/v1/logs/sources') {
      return makeJSONResponse({ ok: true, data: [{ source: 'audit', label: 'audit' }, { source: 'keel', label: 'keel' }, { source: 'site:blog', label: 'site:blog' }] });
    }
    if (url.startsWith('/api/v1/logs/tail')) {
      return makeJSONResponse({
        ok: true,
        data: empty ? [] : [
          { timestamp: '2026-12-24T20:00:01Z', level: 'info', message: `hello ${XSS_CANARY}` },
          { timestamp: '2026-12-24T20:00:01Z', level: 'info', message: 'identical line' },
          { timestamp: '2026-12-24T20:00:01Z', level: 'info', message: 'identical line' },
          { timestamp: '2026-12-24T20:00:02Z', level: 'error', message: '\x1b[31mboom failed\x1b[0m' },
        ],
      });
    }

    // Sites, Certs, ACME
    if (url === '/api/v1/sites' && method === 'GET') {
      return makeJSONResponse({
        ok: true,
        data: empty ? [] : [
          {
            name: 'blog',
            domains: ['blog.example.com'],
            upstream: 'http://127.0.0.1:3000',
            static_root: '',
            proxy_engine: 'caddy',
            tls_mode: 'auto',
            auto_https: true,
            force_https: true,
            websocket: true,
            enabled: true,
            notes: `desc ${XSS_CANARY}`,
            last_probe: { ok: true, status: 200, latency_ms: 15 },
          },
        ],
      });
    }
    if (url === '/api/v1/sites/preview') {
      return makeJSONResponse({ ok: true, data: { valid: true, risk: 'low', messages: ['syntax ok'], diff: '--- a/Caddyfile\n+++ b/Caddyfile\n@@ -1 +1 @@\n-old\n+new', rendered_config: 'blog.example.com {}', equivalent_commands: ['caddy validate'], dry_run: true } });
    }
    if (url.startsWith('/api/v1/sites/') && url.endsWith('/probe')) {
      return makeJSONResponse({ ok: true, data: { ok: true, status: 200, latency_ms: 12 } });
    }
    if (url.startsWith('/api/v1/sites/') && url.endsWith('/access-stats')) {
      return makeJSONResponse({ ok: true, data: { total_requests: 120, total_bytes: 40960, status_2xx: 110, status_4xx: 8, status_5xx: 2, top_paths: [{ key: '/api', count: 80 }], top_ips: [{ key: '203.0.113.5', count: 50 }], recent_errors: [{ status: 502, method: 'GET', path: '/bad', client_ip: '203.0.113.5' }] } });
    }
    if (url.startsWith('/api/v1/sites')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }
    if (url === '/api/v1/certs' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ id: 'cert-1', name: `wildcard-${XSS_CANARY}`, issuer: 'Let\'s Encrypt', sans: ['*.example.com'], not_after: NOW_ISO, status: 'valid' }] });
    }
    if (url === '/api/v1/certs/inspect') {
      return makeJSONResponse({ ok: true, data: { subject: 'example.com', issuer: 'R3', sans: ['example.com'], not_after: NOW_ISO, days_left: 60, tls_version: 'TLS 1.3' } });
    }
    if (url.startsWith('/api/v1/certs')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }
    if (url === '/api/v1/acme') {
      return makeJSONResponse({
        ok: true,
        data: {
          has_cloudflare_token: true,
          has_alidns_credentials: true,
          has_dnspod_credentials: false,
          auto_renew: { enabled: true, within_days: 30, interval_hours: 24, last_run_at: NOW_ISO, last_summary: 'no orders due for renewal' },
        },
      });
    }
    if (url === '/api/v1/acme/orders' && method === 'GET') {
      return makeJSONResponse({
        ok: true,
        data: empty ? [] : [{ id: 'ord-1', domains: ['blog.example.com'], challenge_type: 'dns-01', dns_provider: 'cloudflare', status: 'pending', staging: true, challenges: [{ type: 'dns-01', dns_name: '_acme-challenge.blog.example.com', dns_value: 'tok123' }] }],
      });
    }
    if (url.startsWith('/api/v1/acme/logs')) {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ timestamp: NOW_ISO, action: 'renew', status: 'ok', message: `ok ${XSS_CANARY}` }] });
    }
    if (url.startsWith('/api/v1/acme')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }

    // Docker & Stacks
    if (url === '/api/v1/stacks' && method === 'GET') {
      return makeJSONResponse({
        ok: true,
        data: empty ? [] : [{ name: 'webstack', description: `desc ${XSS_CANARY}`, status: 'running', drifted: true, compose_engine: 'docker compose', compose_yaml: 'services:\n  web:\n    image: nginx:alpine\n', env: { PORT: '8080', SECRET: '********' }, enabled: true, auto_restart: true }],
      });
    }
    if (url.endsWith('/env')) {
      return makeJSONResponse({ ok: true, data: { PORT: '8080', API_KEY: 'topsecret' } });
    }
    if (url === '/api/v1/stacks/preview') {
      return makeJSONResponse({ ok: true, data: { diff: '--- a/compose.yml\n+++ b/compose.yml\n@@ -1 +1 @@\n-a\n+b', equivalent_commands: ['docker compose config'], dry_run: true } });
    }
    if (url.startsWith('/api/v1/stacks')) {
      return makeJSONResponse({ ok: true, data: { command: 'docker compose up -d', output: 'Started' } });
    }
    if (url.startsWith('/api/v1/docker/containers') && url.endsWith('/inspect')) {
      return makeJSONResponse({ ok: true, data: { Id: 'abcdef1234567890', Name: '/nginx-1', Config: { Image: 'nginx:alpine', Env: ['A=1'] }, State: { Status: 'running' }, HostConfig: { NetworkMode: 'bridge' }, Mounts: [{ Source: '/data', Destination: '/var/data' }] } });
    }
    if (url.startsWith('/api/v1/docker/containers') && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ id: 'abcdef1234567890', name: `nginx-${XSS_CANARY}`, image: 'nginx:alpine', state: 'running', ports: ['80/tcp'] }] });
    }
    if (url === '/api/v1/docker/df') {
      return makeJSONResponse({ ok: true, data: { images_size: '120 MB', containers_size: '12 MB', volumes_size: '45 MB' } });
    }
    if (url === '/api/v1/docker/stats') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ id: 'abcdef1234567890', cpu_percent: 3.4, mem_used_bytes: 32 * 1024 * 1024 }] });
    }
    if (url === '/api/v1/docker/images' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ id: 'sha256:1234567890ab', repository: 'nginx', tag: 'alpine', size: '42 MB', created_at: NOW_ISO }] });
    }
    if (url === '/api/v1/docker/volumes' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ name: 'app_data', driver: 'local', mountpoint: '/var/lib/docker/volumes/app_data' }] });
    }
    if (url === '/api/v1/docker/networks' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ id: 'net1234567890', name: 'keel_net', driver: 'bridge', scope: 'local' }] });
    }
    if (url === '/api/v1/docker/convert-run') {
      return makeJSONResponse({ ok: true, data: { compose_yaml: 'services:\n  redis:\n    image: redis:7-alpine\n', env: { REDIS_HOST: '127.0.0.1' }, warnings: ['verify port bind'] } });
    }
    if (url.startsWith('/api/v1/docker')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }

    // Apps catalog
    if (url.startsWith('/api/v1/apps') && method === 'GET') {
      return makeJSONResponse({
        ok: true,
        data: empty
          ? { apps: [], categories: [] }
          : {
              categories: ['database', 'monitoring'],
              apps: [
                {
                  id: 'postgres',
                  name: `PostgreSQL ${XSS_CANARY}`,
                  category: 'database',
                  version: '16',
                  image: 'postgres:16-alpine',
                  summary: `Relational DB ${XSS_CANARY}`,
                  fields: [
                    { key: 'PORT', label: 'Port', type: 'port', default: '5432', required: true },
                    { key: 'PASSWORD', label: 'Password', type: 'password', secret: true, required: true },
                    { key: 'ENABLE_TLS', label: 'TLS', type: 'bool', default: 'true' },
                    { key: 'MODE', label: 'Mode', type: 'select', options: ['standalone', 'replica'], default: 'standalone' },
                  ],
                },
              ],
            },
      });
    }
    if (url.endsWith('/preview') && url.startsWith('/api/v1/apps/')) {
      return makeJSONResponse({ ok: true, data: { compose_yaml: 'services:\n  db:\n    image: postgres:16-alpine\n', warnings: ['check password'] } });
    }
    if (url.endsWith('/deploy') && url.startsWith('/api/v1/apps/')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }

    // Services
    if (url === '/api/v1/services' && method === 'GET') {
      return makeJSONResponse({
        ok: true,
        data: empty ? [] : [
          { name: 'api-worker', status: 'active', pid: 555, boot_enabled: true, exec_start: `/srv/app/server --tag ${XSS_CANARY}`, working_dir: '/srv/app', user: 'www-data', restart_policy: 'on-failure', enabled: true },
        ],
      });
    }
    if (url === '/api/v1/services/preview') {
      return makeJSONResponse({ ok: true, data: { diff: '--- a/unit\n+++ b/unit\n@@ -1 +1 @@\n-old\n+new', rendered_config: '[Service]\nExecStart=/srv/app/server', equivalent_commands: ['systemctl daemon-reload'], dry_run: true } });
    }
    if (url.startsWith('/api/v1/services')) {
      return makeJSONResponse({ ok: true, data: { command: 'systemctl restart api-worker', output: 'ok' } });
    }

    // Databases
    if (url === '/api/v1/databases/drivers') {
      return makeJSONResponse({ ok: true, data: { mysql: true, psql: true, sqlite3: true } });
    }
    if (url === '/api/v1/databases/connections' && method === 'GET') {
      return makeJSONResponse({
        ok: true,
        data: empty ? [] : [
          { id: 'dbc-my', name: `primary-mysql-${XSS_CANARY}`, engine: 'mysql', host: '127.0.0.1', port: 3306, username: 'root', database: 'app', has_password: true, notes: `note ${XSS_CANARY}` },
          { id: 'dbc-pg', name: 'analytics-pg', engine: 'postgres', host: '127.0.0.1', port: 5432, username: 'postgres', database: 'analytics', has_password: true },
        ],
      });
    }
    if (url.endsWith('/ping')) {
      return makeJSONResponse({ ok: true, data: { ok: true, latency_ms: 4, version: '8.0.36' } });
    }
    if (/\/dbs\/[^/]+\/tables$/.test(url)) {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ name: 'users', engine: 'InnoDB', rows: 42, size_bytes: 16384 }] });
    }
    if (/\/dbs$/.test(url) && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ name: 'app', size_bytes: 65536, tables: 5 }] });
    }
    if (url.endsWith('/dump')) {
      return makeJSONResponse({ ok: true, data: { dry_run: false, filename: 'app.sql.gz', size_bytes: 8192, sha256: 'deadbeef1234567890abcdef1234567890' } });
    }
    if (url.endsWith('/query')) {
      return makeJSONResponse({ ok: true, data: { columns: ['id', 'name'], rows: [[1, `alice ${XSS_CANARY}`]], row_count: 1, duration_ms: 3 } });
    }
    if (url.startsWith('/api/v1/databases')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }

    // Files
    if (url === '/api/v1/files/roots') {
      return makeJSONResponse({ ok: true, data: [{ id: 'data', label: 'data' }, { id: 'srv', label: 'srv' }] });
    }
    if (url.startsWith('/api/v1/files/stat')) {
      return makeJSONResponse({ ok: true, data: { name: 'config.yaml', mode: '0644', size_bytes: 128, mod_time: NOW_ISO, owner: 'root', group: 'root', protected: false } });
    }
    if (url.startsWith('/api/v1/files/content') && method === 'GET') {
      if (url.includes('bundle.tar.gz')) {
        return makeJSONResponse({ ok: true, data: { path: 'bundle.tar.gz', binary: true, sha256: 'abc123456789' } });
      }
      return makeJSONResponse({ ok: true, data: { path: 'config.yaml', content: 'port: 8090\n', sha256: 'abc1234567890', readonly: false } });
    }
    if (url === '/api/v1/files/preview') {
      return makeJSONResponse({ ok: true, data: { diff: '--- a/config.yaml\n+++ b/config.yaml\n@@ -1 +1 @@\n-port: 8090\n+port: 8091' } });
    }
    if (url.startsWith('/api/v1/files/trash') && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ id: 'tr-1', name: 'old.log', original_path: 'logs/old.log', size_bytes: 1024, deleted_at: NOW_ISO }] });
    }
    if (url.startsWith('/api/v1/files/search')) {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ path: 'config.yaml', line: 1 }] });
    }
    if (url.startsWith('/api/v1/files') && method === 'GET') {
      return makeJSONResponse({
        ok: true,
        data: empty ? [] : [
          { name: 'subdir', path: 'subdir', is_dir: true, size_bytes: 0, mod_time: NOW_ISO },
          { name: `config-${XSS_CANARY}.yaml`, path: 'config.yaml', is_dir: false, size_bytes: 128, mod_time: NOW_ISO },
          { name: 'bundle.tar.gz', path: 'bundle.tar.gz', is_dir: false, size_bytes: 4096, mod_time: NOW_ISO },
        ],
      });
    }
    if (url.startsWith('/api/v1/files')) {
      return makeJSONResponse({ ok: true, data: { sha256: 'newsha1234567890' } });
    }

    // Terminal
    if (url === '/api/v1/meta/capabilities') {
      return makeJSONResponse({ ok: true, data: { allow_shell: Boolean(state.allowShell) } });
    }
    if (url === '/api/v1/terminal/snippets' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ id: 'sn-1', name: `Disk ${XSS_CANARY}`, command: 'df -h' }] });
    }
    if (url === '/api/v1/console/exec') {
      return makeJSONResponse({ ok: true, data: { command: body?.command || 'uptime', exit_code: 0, duration_ms: 5, output: `\x1b[32mup 10 days ${XSS_CANARY}\x1b[0m` } });
    }
    if (url.startsWith('/api/v1/terminal/snippets')) {
      return makeJSONResponse({ ok: true, data: { id: 'sn-2' } });
    }

    // Firewall
    if (url === '/api/v1/firewall' && method === 'GET') {
      return makeJSONResponse({
        ok: true,
        data: {
          state: {
            revision: 3,
            driver: 'nftables',
            enabled: true,
            docker_guard: true,
            default_inbound: 'deny',
            protected_ports: [22, 8090],
            rules: empty ? [] : [
              { id: 'r1', action: 'allow', direction: 'in', protocol: 'tcp', port: '443', source: 'any', comment: `HTTPS ${XSS_CANARY}`, enabled: true },
              { id: 'r2', action: 'deny', direction: 'in', protocol: 'tcp', port: '22', source: 'any', comment: 'risky ssh', enabled: true },
            ],
          },
          deadman: { active: true, remaining_seconds: 45, summary: 'test' },
          nftables: 'table inet keel {}',
          ufw: ['ufw allow 443/tcp'],
        },
      });
    }
    if (url === '/api/v1/firewall/preview') {
      return makeJSONResponse({ ok: true, data: { messages: ['protected ports checked'], diff: '--- a/fw\n+++ b/fw\n@@ -1 +1 @@\n-old\n+new', equivalent_commands: ['nft -c -f keel.nft'], dry_run: true } });
    }
    if (url === '/api/v1/firewall/apply') {
      return makeJSONResponse({ ok: true, data: { deadman: { active: true, remaining_seconds: 60, summary: 'applied' } } });
    }
    if (url.startsWith('/api/v1/firewall')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }

    // Security (SSH, Fail2ban, Toolbox)
    if (url === '/api/v1/security/ssh' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: { dry_run: true, settings: { port: 22, permit_root_login: 'no', password_authentication: 'no', pubkey_authentication: 'yes', max_auth_tries: 4 } } });
    }
    if (url === '/api/v1/security/ssh/preview' || (url === '/api/v1/security/ssh' && method === 'PUT')) {
      return makeJSONResponse({ ok: true, data: { dry_run: true, path: '/etc/ssh/sshd_config', diff: '--- a/sshd\n+++ b/sshd\n@@ -1 +1 @@\n-Port 22\n+Port 2222' } });
    }
    if (url === '/api/v1/security/ssh/keys' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ id: 'k1', type: 'ssh-ed25519', fingerprint: 'SHA256:abc', comment: `admin ${XSS_CANARY}` }] });
    }
    if (url === '/api/v1/security/fail2ban') {
      return makeJSONResponse({ ok: true, data: { available: true, active: true, message: 'fail2ban active', jails: empty ? [] : [{ name: 'sshd', currently_failed: 2, total_failed: 10, currently_banned: 1, total_banned: 3, banned_ips: ['203.0.113.10'] }] } });
    }
    if (url === '/api/v1/security/sessions') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ user: 'admin', terminal: 'pts/0', host: '10.0.0.2', login_at: NOW_ISO }] });
    }
    if (url === '/api/v1/toolbox/info') {
      return makeJSONResponse({ ok: true, data: { hostname: `host-${XSS_CANARY}`, timezone: 'UTC', dns_servers: ['1.1.1.1'], swap_total_bytes: 1024 * 1024 * 1024, kernel_version: '6.8.0' } });
    }
    if (url === '/api/v1/toolbox/hosts' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ ip: '127.0.0.1', hostnames: ['localhost', 'app.local'], comment: `local ${XSS_CANARY}`, enabled: true }] });
    }
    if (url.startsWith('/api/v1/toolbox/hosts')) {
      return makeJSONResponse({ ok: true, data: { dry_run: true, path: '/etc/hosts', diff: '--- a/hosts\n+++ b/hosts\n@@ -1 +1 @@\n-old\n+new' } });
    }
    if (url.startsWith('/api/v1/security')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }

    // Schedules, Backups, S3, Revisions
    if (url === '/api/v1/schedules' && method === 'GET') {
      return makeJSONResponse({
        ok: true,
        data: empty ? [] : [
          { id: 'sch-1', name: `nightly-${XSS_CANARY}`, task_type: 'backup_site_config', cron_expr: '0 3 * * *', task_params: { site: 'blog' }, enabled: true, next_run_at: NOW_ISO, last_status: 'ok', last_run_at: NOW_ISO },
        ],
      });
    }
    if (/\/api\/v1\/schedules\/[^/]+\/run$/.test(url)) {
      return makeJSONResponse({ ok: true, data: { output: '' } });
    }
    if (/\/api\/v1\/schedules\/[^/]+\/runs/.test(url)) {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ status: 'ok', started_at: NOW_ISO, duration_ms: 42, output: `done ${XSS_CANARY}` }] });
    }
    if (url.startsWith('/api/v1/schedules')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }
    if (url === '/api/v1/backups/archives' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ id: 'bk-1', filename: `keel-${XSS_CANARY}.tar.gz`, size_bytes: 20480, encrypted: true, sha256: '1234567890abcdef', created_at: NOW_ISO }] });
    }
    if (url === '/api/v1/backups/policies' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ id: 'pol-1', name: 'nightly', target: 'all', schedule_cron: '0 3 * * *', retention_count: 7, include_paths: ['sites', 'stacks'], encrypt: true, enabled: true }] });
    }
    if (url === '/api/v1/backups/s3' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: { config: { enabled: true, endpoint: 'https://s3.example.com', region: 'us-east-1', bucket: 'keel-bk', prefix: 'prod/', access_key_id: 'AKIA123', retention_count: 7, auto_upload_s3: true }, has_secret: true } });
    }
    if (url === '/api/v1/backups/s3/objects' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: { objects: empty ? [] : [{ key: 'prod/keel-1.tar.gz', size: 20480, last_modified: NOW_ISO }] } });
    }
    if (url === '/api/v1/backups/s3/restore') {
      return makeJSONResponse({ ok: true, data: { files: ['sites/blog.json'] } });
    }
    if (url === '/api/v1/backups/s3/prune') {
      return makeJSONResponse({ ok: true, data: { deleted: ['prod/old.tar.gz'] } });
    }
    if (url.endsWith('/verify') && url.startsWith('/api/v1/backups/')) {
      return makeJSONResponse({ ok: true, data: { valid: true, message: 'SHA-256 verified' } });
    }
    if (url.endsWith('/restore-preview')) {
      return makeJSONResponse({ ok: true, data: { filename: 'keel-1.tar.gz', safety_note: 'Snapshot taken first', files: ['sites/blog.json'] } });
    }
    if (url.endsWith('/restore')) {
      return makeJSONResponse({ ok: true, data: { restored_files: 3 } });
    }
    if (url === '/api/v1/backups/run') {
      return makeJSONResponse({ ok: true, data: { filename: 'keel-now.tar.gz' } });
    }
    if (url.startsWith('/api/v1/backups')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }
    if (url.startsWith('/api/v1/revisions') && url.endsWith('/diff')) {
      return makeJSONResponse({ ok: true, data: { diff: '--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new' } });
    }
    if (url.startsWith('/api/v1/revisions') && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ id: 'rev-1', path: 'sites/blog.json', summary: `edit ${XSS_CANARY}`, source: 'ui', author: 'admin', created_at: NOW_ISO }] });
    }
    if (url.startsWith('/api/v1/revisions')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }

    // Plans & Drift
    if (url.startsWith('/api/v1/plans') && method === 'GET') {
      return makeJSONResponse({
        ok: true,
        data: empty ? [] : [
          {
            id: 'pl-1',
            title: `Update hosts ${XSS_CANARY}`,
            status: 'pending',
            risk: 'high',
            source: 'mcp',
            resource_type: 'hosts',
            resource_name: 'api.internal',
            action: 'update',
            author: 'claude-code',
            created_at: NOW_ISO,
            rationale: `Routing fix ${XSS_CANARY}`,
            risk_reasons: ['modifies /etc/hosts'],
            validation_ok: true,
            validation_messages: ['valid'],
            diff: '--- a/hosts\n+++ b/hosts\n@@ -1 +1 @@\n-10.0.0.1 old\n+10.0.0.2 api.internal',
            equivalent_commands: ['echo "10.0.0.2 api.internal" >> /etc/hosts'],
            steps: [{ id: 1 }, { id: 2 }],
          },
          {
            id: 'pl-2',
            title: 'Applied site change',
            status: 'applied',
            risk: 'low',
            source: 'ui',
            resource_type: 'site',
            resource_name: 'blog',
            action: 'update',
            author: 'admin',
            created_at: NOW_ISO,
            previous_revision_id: 'rev-1',
          },
        ],
      });
    }
    if (url === '/api/v1/drift' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ path: 'sites/blog.json', kind: 'drifted', diff: '--- a/sites/blog.json\n+++ b/sites/blog.json\n@@ -1 +1 @@\n-a\n+b' }] });
    }
    if (url.startsWith('/api/v1/plans') || url.startsWith('/api/v1/drift')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }

    // Alerts & Audit
    if (url === '/api/v1/alerts/rules' && method === 'GET') {
      return makeJSONResponse({
        ok: true,
        data: empty ? [] : [{ id: 'ar-1', name: `CPU High ${XSS_CANARY}`, type: 'cpu_high', target: '*', severity: 'critical', threshold: 90, for_seconds: 60, cooldown_minutes: 15, channel_ids: ['ch-1'], enabled: true }],
      });
    }
    if (url === '/api/v1/alerts/channels' && method === 'GET') {
      return makeJSONResponse({
        ok: true,
        data: empty ? [] : [{ id: 'ch-1', name: `Ops Slack ${XSS_CANARY}`, type: 'slack', target_url: 'https://hooks.slack.test/abc', has_secret: true, enabled: true }],
      });
    }
    if (url === '/api/v1/alerts/state') {
      return makeJSONResponse({ ok: true, data: empty ? {} : { 'ar-1': { firing: true, last_notified_at: NOW_ISO, last_message: `CPU 95% ${XSS_CANARY}` } } });
    }
    if (url.startsWith('/api/v1/alerts/history')) {
      return makeJSONResponse({
        ok: true,
        data: empty ? [] : [{ timestamp: NOW_ISO, status: 'firing', rule_id: 'ar-1', rule_name: 'CPU High', message: `Alert ${XSS_CANARY}`, channel_results: [{ channel_name: 'Ops Slack', ok: true }, { channel_name: 'Pager', ok: false, error: 'timeout' }] }],
      });
    }
    if (url.startsWith('/api/v1/alerts')) {
      return makeJSONResponse({ ok: true, data: { ok: true } });
    }
    if (url === '/api/v1/audit/verify') {
      state.auditVerifyCount++;
      return makeJSONResponse({ ok: true, data: { ok: true, total_events: 42, chained_events: 42, legacy_unhashed_events: 0, head_hash: 'abcdef1234567890abcdef' } });
    }
    if (url.startsWith('/api/v1/audit')) {
      return makeJSONResponse({
        ok: true,
        data: empty ? [] : [{ timestamp: NOW_ISO, status: 'ok', action: 'site.save', target: 'blog', actor: 'admin', source: 'ui', summary: `Saved ${XSS_CANARY}` }],
        meta: { total: empty ? 0 : 120 },
      });
    }

    // Settings, Users, Tokens, Sessions
    if (url === '/api/v1/settings' && method === 'GET') {
      return makeJSONResponse({
        ok: true,
        data: { instance_name: `prod-${XSS_CANARY}`, proxy_engine: 'caddy', deadman_seconds: 60, session_ttl_minutes: 1440, session_idle_minutes: 120, trusted_proxies: ['127.0.0.1/32'], file_roots: ['/srv'], bind_addr: '127.0.0.1:8090', git_sync: true, backup_passphrase_set: true },
      });
    }
    if (url === '/api/v1/users' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ username: 'admin', role: 'admin', totp_enabled: true }, { username: `ops-${XSS_CANARY}`, role: 'operator', totp_enabled: false }] });
    }
    if (url === '/api/v1/tokens' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ id: 'tk-1', name: `ci-${XSS_CANARY}`, prefix: 'keel_abc', scope: 'propose_only', expires_at: NOW_ISO }] });
    }
    if (url === '/api/v1/tokens' && method === 'POST') {
      return makeJSONResponse({ ok: true, data: { id: 'tk-new', secret: 'keel_secret_minted_12345' } }, 201);
    }
    if (url === '/api/v1/auth/sessions' && method === 'GET') {
      return makeJSONResponse({ ok: true, data: empty ? [] : [{ id: 'ses-1', username: 'admin', ip: '127.0.0.1', last_seen_at: NOW_ISO, expires_at: NOW_ISO, current: true }, { id: 'ses-2', username: 'admin', ip: '10.0.0.5', last_seen_at: NOW_ISO, expires_at: NOW_ISO, current: false }] });
    }
    if (url === '/api/v1/auth/totp/setup') {
      return makeJSONResponse({ ok: true, data: { secret: 'JBSWY3DPEHPK3PXP', otpauth_url: 'otpauth://totp/Keel:admin?secret=JBSWY3DPEHPK3PXP&issuer=Keel' } });
    }
    return makeJSONResponse({ ok: true, data: { ok: true } });
  };

  return { handler, state };
}

// ============================================================================
// 1. Overview (Overview, Processes tab, Topology tab, Probes tab + SSE pause)
// ============================================================================
test('view 1: overview.js renders populated/empty/error, honors SSE pause, routes aliases, cleans up Probe chart & timers', async () => {
  const h = createHarness();
  try {
    const api = makeRichAPI();
    h.env.setFetch(api.handler);
    const ctx = h.makeCtx('#/overview');
    await overviewView.mount(h.root, ctx);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });

    // Compact Doctor strip toggle & recheck
    const docStrip = h.root.querySelector('.doctor-strip');
    assert.ok(docStrip, 'Doctor strip must render on Overview');
    h.root.querySelector('[data-doctor-toggle]')?.click();
    h.root.querySelector('[data-doctor-recheck]')?.click();
    await flushMicrotasks(6);

    // Live metric updates KPIs when running, and is ignored when paused (intervalMs === 0)
    h.emitLiveMetric({ hostname: 'live-host', uptime_seconds: 7200, cpu_cores: 8, cpu_percent: 55.5, mem_percent: 44.4, disk_percent: 33.3, collected_at: '2026-12-24T20:01:00Z' });
    assert.equal(h.root.querySelector('#ov-cpu-val').textContent, '55.5%');

    const intSel = h.root.querySelector('#ov-interval');
    intSel.value = '0';
    intSel.dispatchEvent(new MiniEvent('change', { bubbles: true }));
    h.emitLiveMetric({ cpu_percent: 99.9, mem_percent: 99.9, disk_percent: 99.9, collected_at: '2026-12-24T20:02:00Z' });
    assert.equal(h.root.querySelector('#ov-cpu-val').textContent, '55.5%', 'SSE live metric must not mutate KPIs when paused');

    // Attention queue alias click (`stacks` -> containers?tab=stacks via parseRoute)
    const stackBtn = [...h.root.querySelectorAll('[data-go]')].find((b) => b.dataset.go === 'stacks');
    assert.ok(stackBtn);
    stackBtn.click();
    assert.equal(h.navLog.at(-1).view, 'containers');
    assert.equal(h.navLog.at(-1).opts.params.tab, 'stacks');

    // Switch chart range
    h.root.querySelector('[data-chart-range="6h"]')?.click();
    await flushMicrotasks(6);

    // Switch to Probes sub-tab -> run probe, open history drawer (chart cleanup!), overflow menu -> alert-on-down
    h.root.querySelector('[data-ov-tab="probes"]').click();
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    h.root.querySelector('[data-pr-run]')?.click();
    await flushMicrotasks(6);
    h.root.querySelector('[data-pr-hist]')?.click();
    await flushMicrotasks(6);
    assert.ok(h.env.document.querySelector('#pr-hist-chart'));
    closeAllOverlays({ restoreFocus: false, immediate: true });
    // Overflow menu -> Alert on down
    const trig = h.root.querySelector('.overflow-trigger');
    assert.ok(trig, 'Probes row must render overflow menu trigger');
    trig.click();
    const menuItems = [...h.root.querySelectorAll('.overflow-item')];
    assert.ok(menuItems.length >= 3);
    menuItems[1].click(); // Alert on down
    assert.equal(h.navLog.at(-1).view, 'alerts');
    assert.equal(h.navLog.at(-1).opts.params.type, 'probe_down');

    // Switch to Processes and Topology embedded sub-tabs
    h.root.querySelector('[data-ov-tab="processes"]').click();
    await flushMicrotasks(8);
    assert.equal(h.root.querySelectorAll('h1').length, 1, 'embedded Processes tab must keep exact single <h1>');
    h.root.querySelector('[data-ov-tab="topology"]').click();
    await flushMicrotasks(8);
    assert.equal(h.root.querySelectorAll('h1').length, 1, 'embedded Topology tab must keep exact single <h1>');

    h.cleanupAndVerifyZeroLeaks(ctx, { allowResidualTimeouts: true });

    // Probes ?action=new prefill + empty & error states
    const emptyApi = makeRichAPI({ empty: true });
    h.env.setFetch(emptyApi.handler);
    const ctx2 = h.makeCtx('#/overview?tab=probes&action=new&name=blog&url=https://blog.example.com');
    await overviewView.mount(h.root, ctx2);
    await flushMicrotasks(8);
    assert.equal(h.env.document.querySelector('#pr-name')?.value, 'blog');
    assert.equal(h.env.document.querySelector('#pr-target')?.value, 'https://blog.example.com');
    h.cleanupAndVerifyZeroLeaks(ctx2);

    const errApi = makeRichAPI({ fail: true });
    h.env.setFetch(errApi.handler);
    const ctx3 = h.makeCtx('#/overview');
    await overviewView.mount(h.root, ctx3);
    await flushMicrotasks(8);
    assert.equal(h.root.querySelector('#ov-stale-banner')?.hidden, false, 'error state must reveal offline/stale banner');
    h.cleanupAndVerifyZeroLeaks(ctx3);
  } finally {
    h.teardown();
  }
});

// ============================================================================
// 2 & 3. Processes & Topology standalone views
// ============================================================================
test('views 2 & 3: processes.js and topology.js standalone populated/empty/error, delegation, parseRoute & XSS', async () => {
  const h = createHarness();
  try {
    // Processes populated
    const api = makeRichAPI();
    h.env.setFetch(api.handler);
    const pCtx = h.makeCtx('#/processes');
    await processesView.mount(h.root, pCtx);
    await flushMicrotasks(6);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    // Search & kernel toggle & sort & delegated SIGTERM confirm
    const q = h.root.querySelector('#proc-q');
    q.value = 'worker';
    q.dispatchEvent(new MiniEvent('input', { bubbles: true }));
    h.root.querySelector('#proc-hide-kernel').checked = false;
    h.root.querySelector('#proc-hide-kernel').dispatchEvent(new MiniEvent('change', { bubbles: true }));
    const sortSel = h.root.querySelector('#proc-sort');
    sortSel.value = 'mem';
    sortSel.dispatchEvent(new MiniEvent('change', { bubbles: true }));
    await flushMicrotasks(6);
    const termBtn = h.root.querySelector('[data-sig="SIGTERM"]:not([disabled])');
    termBtn?.click();
    await flushMicrotasks(4);
    h.env.document.querySelector('[data-cfm="yes"]')?.click();
    await flushMicrotasks(6);
    h.cleanupAndVerifyZeroLeaks(pCtx);

    // Processes empty
    h.env.setFetch(makeRichAPI({ empty: true }).handler);
    const pEmpty = h.makeCtx('#/processes');
    await processesView.mount(h.root, pEmpty);
    await flushMicrotasks(6);
    assertViewInvariants(h.root, h.env, { standalone: true });
    h.cleanupAndVerifyZeroLeaks(pEmpty);

    // Topology populated + node drawer -> parseRoute('docker') -> containers?tab=containers
    h.env.setFetch(api.handler);
    const tCtx = h.makeCtx('#/topology');
    await topologyView.mount(h.root, tCtx);
    await flushMicrotasks(6);
    assertViewInvariants(h.root, h.env, { standalone: true });
    const stackNode = h.root.querySelector('[data-nid="stack:app"]');
    assert.ok(stackNode);
    stackNode.click();
    await flushMicrotasks(4);
    h.env.document.querySelector('#topo-jump')?.click();
    assert.equal(h.navLog.at(-1).view, 'containers');
    assert.equal(h.navLog.at(-1).opts.params.tab, 'containers');
    h.env.resizeObservers.at(-1)?.trigger(640);
    h.cleanupAndVerifyZeroLeaks(tCtx);

    // Topology empty -> CTA jumps to sites?action=new
    h.env.setFetch(makeRichAPI({ empty: true }).handler);
    const tEmpty = h.makeCtx('#/topology');
    await topologyView.mount(h.root, tEmpty);
    await flushMicrotasks(6);
    assertViewInvariants(h.root, h.env, { standalone: true });
    h.root.querySelector('[data-go]')?.click();
    assert.equal(h.navLog.at(-1).view, 'sites');
    assert.equal(h.navLog.at(-1).opts.params.action, 'new');
    h.cleanupAndVerifyZeroLeaks(tEmpty);
  } finally {
    h.teardown();
  }
});

// ============================================================================
// 4. Logs (wrap toggle, frontier dedup preserving identical same-second lines, SSE cleanup)
// ============================================================================
test('view 4: logs.js preserves identical same-second lines, toggles .wrap in place, and closes EventSource on dispose', async () => {
  const h = createHarness();
  try {
    h.env.setFetch(makeRichAPI().handler);
    const ctx = h.makeCtx('#/logs');
    await logsView.mount(h.root, ctx);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });

    // Both identical same-second lines must be preserved
    const lines = h.root.querySelectorAll('.log-line');
    assert.equal(lines.length, 4, 'identical same-second log lines must not be dropped');

    // Wrap toggle applies .wrap to existing lines AND newly appended SSE lines
    const wrapCb = h.root.querySelector('#log-wrap');
    wrapCb.checked = true;
    wrapCb.dispatchEvent(new MiniEvent('change', { bubbles: true }));
    assert.ok([...h.root.querySelectorAll('.log-msg')].every((m) => m.classList.contains('wrap')));

    const es = h.env.eventSources.at(-1);
    assert.ok(es);
    es.emitOpen();
    es.emitEvent('logs', [
      { timestamp: '2026-12-24T20:00:02Z', level: 'error', message: '\x1b[31mboom failed\x1b[0m' }, // overlap skipped
      { timestamp: '2026-12-24T20:00:03Z', level: 'warn', message: 'fresh live line' },
    ]);
    assert.equal(h.root.querySelectorAll('.log-line').length, 5);
    assert.ok(h.root.querySelectorAll('.log-msg')[4].classList.contains('wrap'));

    // Pause -> buffer -> flush
    h.root.querySelector('#log-pause').click();
    es.emitEvent('logs', [{ timestamp: '2026-12-24T20:00:04Z', level: 'info', message: 'buffered line' }]);
    assert.equal(h.root.querySelector('#log-buf-pill').hidden, false);
    h.root.querySelector('#log-flush').click();
    assert.equal(h.root.querySelectorAll('.log-line').length, 6);

    // Regex, invert, errors-only, copy, clear
    h.root.querySelector('#log-regex').click();
    h.root.querySelector('#log-invert').click();
    h.root.querySelector('#log-errors').click();
    h.root.querySelector('#log-copy').click();
    await flushMicrotasks(4);
    h.root.querySelector('#log-clear').click();
    assert.equal(h.root.querySelectorAll('.log-line').length, 0);

    h.cleanupAndVerifyZeroLeaks(ctx);
  } finally {
    h.teardown();
  }
});

// ============================================================================
// 5. Sites, Certs & ACME (sites?action=new, overflow menu, presets, prefilled SSL & Probe)
// ============================================================================
test('view 5: sites.js handles ?action=new, overflow menu, presets, prefilled SSL/Probe, certs & ACME tabs', async () => {
  const h = createHarness();
  try {
    const api = makeRichAPI();
    h.env.setFetch(api.handler);

    // sites?action=new auto-opens New Site drawer
    const ctx = h.makeCtx('#/sites?action=new');
    await sitesView.mount(h.root, ctx);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true });
    const nameIn = h.env.document.querySelector('#f-name');
    assert.ok(nameIn, 'sites?action=new must auto-open New Site drawer');
    // Test presets & Preview Diff inside drawer
    nameIn.value = 'shop';
    h.env.document.querySelector('#f-domains').value = 'shop.example.com';
    h.env.document.querySelector('[data-site-preset="security"]')?.click();
    h.env.document.querySelector('[data-site-preset="cors"]')?.click();
    h.env.document.querySelector('[data-site-preset="sensitive-files"]')?.click();
    h.env.document.querySelector('[data-tmode="static"]')?.click();
    h.env.document.querySelector('[data-tmode="proxy"]')?.click();
    h.env.document.querySelector('#btn-site-preview')?.click();
    await flushMicrotasks(8);
    assert.ok(h.env.document.querySelector('#site-preview-area')?.textContent.includes('caddy validate'));
    closeAllOverlays({ restoreFocus: false, immediate: true });

    // Site row uses overflow menu -> open Probe, Access Stats, Issue SSL (switches to ACME prefilled!)
    const trig = h.root.querySelector('.overflow-trigger');
    assert.ok(trig, 'Site row must render overflow menu trigger');
    trig.click();
    const items = [...h.root.querySelectorAll('.overflow-item')];
    assert.ok(items.length >= 5);
    // Click Add Probe item -> pre-filled probe modal
    const addProbeItem = items.find((b) => b.dataset.siteAct === 'add-probe' || /probe/i.test(b.textContent) && !/^probe$/i.test(b.textContent.trim()));
    if (addProbeItem) {
      addProbeItem.click();
      await flushMicrotasks(6);
      assert.ok(h.env.document.querySelector('#sp-target')?.value.includes('blog.example.com'));
      closeAllOverlays({ restoreFocus: false, immediate: true });
    }
    // Click Issue SSL -> switches to ACME tab and pre-fills domain
    trig.click();
    const sslItem = [...h.root.querySelectorAll('.overflow-item')].find((b) => /ssl|acme/i.test(b.textContent));
    sslItem?.click();
    await flushMicrotasks(10);
    assert.ok(h.env.document.querySelector('#ao-dom')?.value.includes('blog.example.com'), 'Issue SSL must prefill site domain in ACME order modal');
    closeAllOverlays({ restoreFocus: false, immediate: true });

    // ACME auto-renew save + Certs tab + inspect modal
    h.root.querySelector('#acme-ar-save')?.click();
    await flushMicrotasks(8);
    h.root.querySelector('#sites-tabs [data-tab="certs"]').click();
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    h.root.querySelector('#cert-inspect')?.click();
    await flushMicrotasks(4);
    h.env.document.querySelector('#ci-host').value = 'example.com';
    h.env.document.querySelector('form')?.dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
    await flushMicrotasks(8);
    closeAllOverlays({ restoreFocus: false, immediate: true });
    h.cleanupAndVerifyZeroLeaks(ctx);

    // Empty & Error states
    h.env.setFetch(makeRichAPI({ empty: true }).handler);
    const ctxEmpty = h.makeCtx('#/sites');
    await sitesView.mount(h.root, ctxEmpty);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true });
    h.cleanupAndVerifyZeroLeaks(ctxEmpty);

    h.env.setFetch(makeRichAPI({ fail: true }).handler);
    const ctxErr = h.makeCtx('#/sites');
    await sitesView.mount(h.root, ctxErr);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true });
    h.cleanupAndVerifyZeroLeaks(ctxErr);
  } finally {
    h.teardown();
  }
});

// ============================================================================
// 6. Docker & Compose (zero [object HTMLButtonElement], real copyBtn in .env & convert-run, all 6 tabs)
// ============================================================================
test('view 6: docker.js renders all 6 tabs, real copyBtn in .env & convert-run (zero [object HTML...]), and overflow menus', async () => {
  const h = createHarness();
  try {
    h.env.setFetch(makeRichAPI().handler);
    const ctx = h.makeCtx('#/containers?tab=stacks');
    await dockerView.mount(h.root, ctx);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });

    // Open .env modal via overflow menu -> verify real copyBtn mounted, ZERO [object HTMLButtonElement]
    h.root.querySelector('.overflow-trigger').click();
    const envItem = [...h.root.querySelectorAll('.overflow-item')].find((b) => b.textContent.includes('.env'));
    assert.ok(envItem);
    envItem.click();
    await flushMicrotasks(8);
    assert.ok(h.env.document.querySelector('#env-copy-slot .copy-btn'), '.env modal must mount real .copy-btn');
    assertViewInvariants(h.root, h.env, { standalone: true });
    closeAllOverlays({ restoreFocus: false, immediate: true });

    // Open Stack Editor drawer -> add env row, preview diff
    h.root.querySelector('#btn-new-stack')?.click();
    await flushMicrotasks(6);
    h.env.document.querySelector('#st-name').value = 'demo';
    h.env.document.querySelector('#env-add')?.click();
    h.env.document.querySelector('#st-prev-btn')?.click();
    await flushMicrotasks(8);
    closeAllOverlays({ restoreFocus: false, immediate: true });

    // Containers tab (inspect drawer) + Images + Volumes + Networks + Import (docker run converter)
    for (const tab of ['containers', 'images', 'volumes', 'networks', 'import']) {
      h.root.querySelector(`#docker-tabs [data-tab="${tab}"]`).click();
      await flushMicrotasks(8);
      assertViewInvariants(h.root, h.env, { standalone: true });
    }

    // Run docker run -> Compose converter and verify real .copy-btn
    h.root.querySelector('#run-cmd').value = 'docker run -d --name redis redis:7-alpine';
    h.root.querySelector('#run-convert-btn').click();
    await flushMicrotasks(8);
    assert.ok(h.root.querySelector('#convert-copy-slot .copy-btn'), 'docker run converter must mount real .copy-btn');
    assertViewInvariants(h.root, h.env, { standalone: true });
    h.cleanupAndVerifyZeroLeaks(ctx);

    // Empty & error states
    h.env.setFetch(makeRichAPI({ empty: true }).handler);
    const ctxEmpty = h.makeCtx('#/containers');
    await dockerView.mount(h.root, ctxEmpty);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true });
    h.cleanupAndVerifyZeroLeaks(ctxEmpty);

    h.env.setFetch(makeRichAPI({ fail: true }).handler);
    const ctxErr = h.makeCtx('#/containers');
    await dockerView.mount(h.root, ctxErr);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true });
    h.cleanupAndVerifyZeroLeaks(ctxErr);
  } finally {
    h.teardown();
  }
});

// ============================================================================
// 7 & 8. App Store & Native Services
// ============================================================================
test('views 7 & 8: apps.js and services.js handle populated/empty/error, wizard/editor formModal & overflow menu', async () => {
  const h = createHarness();
  try {
    h.env.setFetch(makeRichAPI().handler);

    // Apps populated + filter + deploy wizard + secret gen + preview + propose
    const aCtx = h.makeCtx('#/apps');
    await appsView.mount(h.root, aCtx);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    const q = h.root.querySelector('#app-q');
    q.value = 'nonexistent-xyz';
    q.dispatchEvent(new MiniEvent('input', { bubbles: true }));
    h.root.querySelector('#app-reset-filter')?.click();
    h.root.querySelector('[data-open-app="postgres"]')?.click();
    await flushMicrotasks(6);
    h.env.document.querySelector('[data-gen-secret]')?.click();
    h.env.document.querySelector('#aw-prev')?.click();
    await flushMicrotasks(8);
    h.env.document.querySelector('#aw-plan')?.click();
    await flushMicrotasks(8);
    assert.equal(h.navLog.at(-1).view, 'plans');
    h.cleanupAndVerifyZeroLeaks(aCtx);

    // Apps error -> errorCard retry
    h.env.setFetch(makeRichAPI({ fail: true }).handler);
    const aErr = h.makeCtx('#/apps');
    await appsView.mount(h.root, aErr);
    await flushMicrotasks(8);
    assert.ok(h.root.querySelector('[data-retry-view]'), 'apps.js error state must show retry button');
    assertViewInvariants(h.root, h.env, { standalone: true });
    h.cleanupAndVerifyZeroLeaks(aErr);

    // Services populated + editor presets + preview + overflow menu
    h.env.setFetch(makeRichAPI().handler);
    const sCtx = h.makeCtx('#/services');
    await servicesView.mount(h.root, sCtx);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    assert.ok(h.root.querySelector('.page-subtitle'), 'services.js must use .page-subtitle');
    assert.ok(h.root.querySelector('.overflow-trigger'), 'services.js row must render overflow menu');
    h.root.querySelector('#btn-new-svc')?.click();
    await flushMicrotasks(6);
    h.env.document.querySelector('#tpl-go')?.click();
    h.env.document.querySelector('#tpl-node')?.click();
    h.env.document.querySelector('#tpl-py')?.click();
    h.env.document.querySelector('#sv-name').value = 'jobs';
    h.env.document.querySelector('#sv-prev-btn')?.click();
    await flushMicrotasks(8);
    closeAllOverlays({ restoreFocus: false, immediate: true });
    h.cleanupAndVerifyZeroLeaks(sCtx);

    // Services empty
    h.env.setFetch(makeRichAPI({ empty: true }).handler);
    const sEmpty = h.makeCtx('#/services');
    await servicesView.mount(h.root, sEmpty);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true });
    h.cleanupAndVerifyZeroLeaks(sEmpty);
  } finally {
    h.teardown();
  }
});

// ============================================================================
// 9. Databases (split DOM identity, engine-aware charset, user validation, query workbench)
// ============================================================================
test('view 9: databases.js preserves connection list DOM across explorer actions, respects engine charset, validates users & runs queries', async () => {
  const h = createHarness();
  try {
    h.env.setFetch(makeRichAPI().handler);
    const ctx = h.makeCtx('#/databases');
    await databasesView.mount(h.root, ctx);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });

    const listContainer = h.root.querySelector('#db-list-container');
    const firstRowBefore = listContainer?.querySelector('.stack-row');
    assert.ok(firstRowBefore);

    // Explore MySQL -> connection list DOM stays untouched!
    h.root.querySelector('[data-db-exp="dbc-my"]').click();
    await flushMicrotasks(8);
    assert.equal(listContainer.querySelector('.stack-row'), firstRowBefore, 'exploring must not wipe connection list');

    // Create DB modal on MySQL shows utf8mb4 charset; on Postgres omits it!
    h.root.querySelector('#db-create-btn').click();
    await flushMicrotasks(4);
    assert.ok(h.env.document.querySelector('#nd-cs'), 'MySQL Create DB modal should include charset input');
    closeAllOverlays({ restoreFocus: false, immediate: true });

    // Tables + Dump
    h.root.querySelector('[data-db-tbl="app"]')?.click();
    await flushMicrotasks(6);
    assert.ok(h.root.querySelector('#db-tables-pane')?.textContent.includes('users'));
    h.root.querySelector('[data-db-dump="app"]')?.click();
    await flushMicrotasks(6);
    closeAllOverlays({ restoreFocus: false, immediate: true });

    // Users sub-tab -> validation & form reset on success
    h.root.querySelector('#db-exp-tabs [data-tab="users"]').click();
    await flushMicrotasks(4);
    h.root.querySelector('#du-name').value = 'app_rw';
    h.root.querySelector('#du-pass').value = 'StrongPass123';
    h.root.querySelector('#du-db').value = 'app';
    h.root.querySelector('#du-form').dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
    await flushMicrotasks(8);
    assert.equal(h.root.querySelector('#du-pass').value, '', 'user password field must clear after submit');

    // Query sub-tab -> run query & export CSV/JSON
    h.root.querySelector('#db-exp-tabs [data-tab="query"]').click();
    await flushMicrotasks(4);
    const ro = h.root.querySelector('#dq-ro');
    ro.checked = false;
    ro.dispatchEvent(new MiniEvent('change', { bubbles: true }));
    assert.equal(h.root.querySelector('#dq-warn').hidden, false);
    h.root.querySelector('#dq-sql').value = 'SELECT 1';
    h.root.querySelector('#dq-run').click();
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    h.root.querySelector('#dq-exp-csv')?.click();
    h.root.querySelector('#dq-exp-json')?.click();
    assert.ok(h.env.blobURLs.length >= 2);

    // Explore Postgres -> Create DB modal must NOT have #nd-cs (utf8mb4)
    h.root.querySelector('[data-db-exp="dbc-pg"]').click();
    await flushMicrotasks(8);
    h.root.querySelector('#db-create-btn').click();
    await flushMicrotasks(4);
    assert.equal(h.env.document.querySelector('#nd-cs'), null, 'Postgres Create DB modal must not hardcode utf8mb4');
    closeAllOverlays({ restoreFocus: false, immediate: true });

    h.cleanupAndVerifyZeroLeaks(ctx, { allowResidualTimeouts: true });

    // Empty state
    h.env.setFetch(makeRichAPI({ empty: true }).handler);
    const ctxEmpty = h.makeCtx('#/databases');
    await databasesView.mount(h.root, ctxEmpty);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true });
    h.cleanupAndVerifyZeroLeaks(ctxEmpty);
  } finally {
    h.teardown();
  }
});

// ============================================================================
// 10. Files (initial listing, editor + unsaved guard cleanup, XHR upload w/ CSRF, trash, search)
// ============================================================================
test('view 10: files.js handles listing, editing, unsaved guard teardown, XHR CSRF upload, trash, chmod & search', async () => {
  const h = createHarness();
  try {
    h.env.setFetch(makeRichAPI().handler);
    h.env.setXHRHandler((xhr) => {
      xhr.emitProgress(50, 100);
      xhr.respond(200, { ok: true, data: { path: 'uploaded.txt' } });
    });

    const ctx = h.makeCtx('#/files');
    await filesView.mount(h.root, ctx);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    assert.ok(h.root.querySelector('.page-subtitle'));

    // Open text file -> edit -> verify hasUnsavedChanges() -> preview diff -> save
    h.root.querySelector('.file-item[data-fp="config.yaml"]').click();
    await flushMicrotasks(8);
    const ta = h.root.querySelector('#fm-ta');
    assert.ok(ta);
    ta.value = 'port: 8091\n';
    ta.dispatchEvent(new MiniEvent('input', { bubbles: true }));
    assert.equal(hasUnsavedChanges(), true, 'editing file must activate unsaved guard');
    h.root.querySelector('#fm-prev')?.click();
    await flushMicrotasks(8);
    h.root.querySelector('#fm-save')?.click();
    await flushMicrotasks(8);
    assert.equal(hasUnsavedChanges(), false, 'saving file must clear unsaved guard');

    // Open binary archive -> extract button present
    h.root.querySelector('.file-item[data-fp="bundle.tar.gz"]').click();
    await flushMicrotasks(8);
    assert.ok(h.root.querySelector('#fm-ed-ext'));

    // Multi-select batch bar + Trash + Chmod + Search
    const cb = h.root.querySelector('[data-sel="config.yaml"]');
    cb.checked = true;
    cb.dispatchEvent(new MiniEvent('change', { bubbles: true }));
    assert.equal(h.root.querySelector('#fm-batch-bar').hidden, false);
    h.root.querySelector('#fm-b-clear')?.click();
    assert.equal(h.root.querySelector('#fm-batch-bar').hidden, true);

    h.root.querySelector('#fm-trash')?.click();
    await flushMicrotasks(6);
    assert.ok(h.env.document.querySelector('[data-tr-res="tr-1"]'));
    closeAllOverlays({ restoreFocus: false, immediate: true });

    h.root.querySelector('[data-chmod="config.yaml"]')?.click();
    await flushMicrotasks(6);
    assert.equal(h.env.document.querySelector('#fm-chmod-in')?.value, '0644');
    closeAllOverlays({ restoreFocus: false, immediate: true });

    // Multi-file upload via XHR attaches X-Keel-CSRF!
    const upIn = h.root.querySelector('#fm-upload');
    upIn.files = [new Blob(['hi'], { type: 'text/plain' })];
    upIn.files[0].name = 'hello.txt';
    upIn.dispatchEvent(new MiniEvent('change', { bubbles: true }));
    await flushMicrotasks(10);
    assert.ok(h.env.xhrInstances.length >= 1, 'file upload must execute XHR');
    assert.equal(h.env.xhrInstances[0].headers['X-Keel-CSRF'], 'csrf-view-test', 'XHR file upload must send X-Keel-CSRF header');

    // Search
    h.root.querySelector('#fm-search').value = 'port';
    h.root.querySelector('#fm-search-go').click();
    await flushMicrotasks(8);

    // Dirty again, then dispose -> must NOT leak unsaved guard!
    h.root.querySelector('.file-item[data-fp="config.yaml"]').click();
    await flushMicrotasks(8);
    const ta2 = h.root.querySelector('#fm-ta');
    ta2.value = 'dirty!';
    ta2.dispatchEvent(new MiniEvent('input', { bubbles: true }));
    assert.equal(hasUnsavedChanges(), true);

    h.cleanupAndVerifyZeroLeaks(ctx);
  } finally {
    h.teardown();
  }
});

// ============================================================================
// 11. Terminal (Diagnostics allow-list + PTY fallback WebSocket + theme sync + WS cleanup)
// ============================================================================
test('view 11: terminal.js handles diagnostics, shell-disabled card, PTY WebSocket fallback & clean dispose', async () => {
  const h = createHarness();
  try {
    const api = makeRichAPI();
    api.state.allowShell = false;
    h.env.setFetch(api.handler);

    // Diagnostics mode when allow_shell is false
    const ctx = h.makeCtx('#/terminal');
    await terminalView.mount(h.root, ctx);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    h.root.querySelector('[data-quick="uptime"]')?.click();
    await flushMicrotasks(8);
    assert.ok(h.root.querySelector('#diag-out').textContent.includes('up 10 days'));
    assert.equal(h.root.querySelectorAll('img').length, 0);

    // Add snippet formModal
    h.root.querySelector('#snp-add')?.click();
    await flushMicrotasks(4);
    h.env.document.querySelector('#sn-name').value = 'Mem';
    h.env.document.querySelector('#sn-cmd').value = 'free -h';
    h.env.document.querySelector('form')?.dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
    await flushMicrotasks(8);

    // Switch to PTY tab when shell disabled -> renders lock card + go-diag button
    h.root.querySelector('#term-tabs [data-tab="pty"]').click();
    await flushMicrotasks(6);
    assert.ok(h.root.querySelector('#go-diag'));
    h.cleanupAndVerifyZeroLeaks(ctx);

    // PTY enabled (fallback WS mode since xterm vendor scripts don't execute in Node)
    api.state.allowShell = true;
    const ctxPty = h.makeCtx('#/terminal?tab=pty');
    // Stub ensureXtermLoaded failure by triggering script error immediately on append
    const origAppend = h.env.document.head.appendChild.bind(h.env.document.head);
    h.env.document.head.appendChild = (node) => {
      const res = origAppend(node);
      if (node.tagName === 'SCRIPT') {
        queueMicrotask(() => node.dispatchEvent(new MiniEvent('error')));
      }
      return res;
    };
    await terminalView.mount(h.root, ctxPty);
    await flushMicrotasks(12);
    assert.ok(h.env.webSockets.length >= 1, 'PTY fallback must open WebSocket');
    const ws = h.env.webSockets.at(-1);
    ws.readyState = 1;
    ws.onopen?.(new MiniEvent('open'));
    ws.onmessage?.(new MiniEvent('message', { data: 'welcome\n' }));
    h.root.querySelector('#pty-in').value = 'whoami';
    h.root.querySelector('#pty-send').click();
    assert.deepEqual(ws.sent, ['whoami\n']);
    h.cleanupAndVerifyZeroLeaks(ctxPty);
  } finally {
    h.teardown();
  }
});

// ============================================================================
// 12 & 13. Firewall & Security (default_inbound, Add Rule modal, unsaved guard, security?tab=hosts)
// ============================================================================
test('views 12 & 13: firewall.js and security.js handle default_inbound, rule modal, unsaved guard, security?tab=hosts & all tabs', async () => {
  const h = createHarness();
  try {
    h.env.setFetch(makeRichAPI().handler);

    // Firewall populated
    const fCtx = h.makeCtx('#/firewall');
    await firewallView.mount(h.root, fCtx);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    assert.ok(h.root.querySelector('#fw-default-in'), 'firewall must expose editable default_inbound select');
    assert.ok(h.root.querySelector('.page-subtitle'));

    // Edit default_inbound -> activates unsaved guard
    const defIn = h.root.querySelector('#fw-default-in');
    defIn.value = 'allow';
    defIn.dispatchEvent(new MiniEvent('change', { bubbles: true }));
    assert.equal(hasUnsavedChanges(), true, 'staging firewall change must activate unsaved guard');

    // Add Rule modal -> submit -> preview -> apply -> rollback
    h.root.querySelector('#fw-add-rule')?.click();
    await flushMicrotasks(4);
    h.env.document.querySelector('#fw-m-port').value = '8443';
    h.env.document.querySelector('#fw-m-comment').value = 'Alt HTTPS';
    h.env.document.querySelector('form')?.dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
    await flushMicrotasks(6);
    assert.ok(h.root.querySelector('#fw-rules-body').textContent.includes('8443'));

    h.root.querySelector('#fw-preview-btn')?.click();
    await flushMicrotasks(8);
    assert.ok(h.root.querySelector('#fw-preview-area').textContent.includes('nft -c'));

    h.root.querySelector('#fw-confirm')?.click();
    await flushMicrotasks(6);
    h.cleanupAndVerifyZeroLeaks(fCtx);

    // Security ?tab=hosts alias -> lands on Toolbox/Hosts tab directly!
    const sCtx = h.makeCtx('#/security?tab=hosts');
    await securityView.mount(h.root, sCtx);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    assert.ok(h.root.querySelector('#sec-hosts-panel'), 'security?tab=hosts must open toolbox/hosts panel');

    // Add host row + Preview + Save
    h.root.querySelector('#hn-ip').value = '10.0.0.9';
    h.root.querySelector('#hn-names').value = 'db.internal';
    h.root.querySelector('#hn-add').click();
    assert.equal(hasUnsavedChanges(), true);
    h.root.querySelector('#hn-prev').click();
    await flushMicrotasks(8);
    h.root.querySelector('#hn-save').click();
    await flushMicrotasks(8);

    // Switch to SSH tab -> Preview + Save + Add Key formModal
    h.root.querySelector('#sec-tabs [data-tab="ssh"]').click();
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    h.root.querySelector('#ssh-prev').click();
    await flushMicrotasks(8);
    h.root.querySelector('#ssh-key-add').click();
    await flushMicrotasks(4);
    h.env.document.querySelector('#sk-pub').value = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest user@host';
    h.env.document.querySelector('form')?.dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
    await flushMicrotasks(8);

    // Switch to Fail2ban tab -> manual ban & unban
    h.root.querySelector('#sec-tabs [data-tab="fail2ban"]').click();
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true });
    h.root.querySelector('#f2b-ban-ip').value = '198.51.100.4';
    h.root.querySelector('#f2b-ban-btn').click();
    await flushMicrotasks(8);
    h.cleanupAndVerifyZeroLeaks(sCtx);
  } finally {
    h.teardown();
  }
});

// ============================================================================
// 14 & 15. Cron/Backups/Revisions & Plans/Drift/MCP
// ============================================================================
test('views 14 & 15: cron-backups.js and plans.js handle clean tabs, policies drawer JSON sync, MCP card & rationale label', async () => {
  const h = createHarness();
  try {
    const api = makeRichAPI();
    h.env.setFetch(api.handler);

    // Cron-Backups populated
    const cbCtx = h.makeCtx('#/automation?tab=cron');
    await cronBackupsView.mount(h.root, cbCtx);
    await flushMicrotasks(8);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    // Tab bar must NOT have conflicting dual class "tabs tabs-underline"
    const autoTabs = h.root.querySelector('#auto-tabs');
    assert.ok(autoTabs.classList.contains('tabs-underline') && !autoTabs.classList.contains('tabs'));

    // Run Now + overflow History + Create modal
    h.root.querySelector('[data-cr-run]')?.click();
    await flushMicrotasks(12);
    h.root.querySelector('.overflow-trigger')?.click();
    const histItem = [...h.root.querySelectorAll('.overflow-item')].find((b) => !b.classList.contains('is-danger'));
    histItem?.click();
    await flushMicrotasks(10);
    closeAllOverlays({ restoreFocus: false, immediate: true });
    h.root.querySelector('#cr-new-hdr')?.click();
    await flushMicrotasks(12);
    h.env.document.querySelector('#cr-name').value = 'ping-job';
    h.env.document.querySelector('#cr-type').value = 'url_curl';
    h.env.document.querySelector('#cr-type').dispatchEvent(new MiniEvent('change', { bubbles: true }));
    h.env.document.querySelector('#cr-url').value = 'https://example.com/health';
    h.env.document.querySelector('#modal-root form')?.dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
    await flushMicrotasks(12);

    // Backups tab -> overflow menu + Policies drawer preserving form edits when peeking <details> + S3 test/save
    h.root.querySelector('#auto-tabs [data-tab="backups"]').click();
    for (let i = 0; i < 40 && !h.root.querySelector('#bk-pol-edit'); i++) await flushMicrotasks(2);
    assert.ok(h.root.querySelector('#bk-pol-edit'), 'Backups tab must render #bk-pol-edit');
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    assert.ok(h.root.querySelector('.overflow-trigger'), 'Backup archive row must use overflow menu');
    h.root.querySelector('#bk-pol-edit').click();
    for (let i = 0; i < 20 && !h.env.document.querySelector('[data-pol-k="name"]'); i++) await flushMicrotasks(2);
    const polName = h.env.document.querySelector('[data-pol-k="name"]');
    assert.ok(polName, 'Policies drawer must render policy name input');
    polName.value = 'nightly-renamed';
    polName.dispatchEvent(new MiniEvent('input', { bubbles: true }));
    h.env.document.querySelector('#pol-add')?.click();
    const rmBtns = [...h.env.document.querySelectorAll('[data-pol-rm]')];
    if (rmBtns.length > 1) rmBtns[rmBtns.length - 1].click();
    const details = h.env.document.querySelector('#modal-root details');
    if (details) details.open = true; // peek raw JSON without typing in raw textarea!
    h.env.document.querySelector('#modal-root form')?.dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
    await flushMicrotasks(16);
    const polSave = api.state.requests.find((r) => r.url === '/api/v1/backups/policies' && r.method === 'PUT');
    assert.equal(polSave?.body?.[0]?.name, 'nightly-renamed', 'peeking raw JSON must not overwrite structured policy edits');

    h.root.querySelector('#s3-test')?.click();
    await flushMicrotasks(10);
    h.root.querySelector('#s3-save')?.click();
    await flushMicrotasks(20);
    h.root.querySelector('#s3-refresh')?.click();
    await flushMicrotasks(10);

    // Revisions tab + Diff drawer
    h.root.querySelector('#auto-tabs [data-tab="revisions"]').click();
    for (let i = 0; i < 30 && !h.root.querySelector('#rev-filter'); i++) await flushMicrotasks(2);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    h.root.querySelector('[data-rdiff]')?.click();
    await flushMicrotasks(10);
    closeAllOverlays({ restoreFocus: false, immediate: true });
    h.cleanupAndVerifyZeroLeaks(cbCtx);

    // Cron empty state -> #cr-empty-add CTA must be rendered!
    h.env.setFetch(makeRichAPI({ empty: true }).handler);
    const cbEmpty = h.makeCtx('#/automation?tab=cron');
    await cronBackupsView.mount(h.root, cbEmpty);
    await flushMicrotasks(12);
    assert.ok(h.root.querySelector('#cr-empty-add'), 'empty Cron tab must render #cr-empty-add CTA button');
    h.cleanupAndVerifyZeroLeaks(cbEmpty);

    // Plans populated + filters + New Proposal rationale label + Reject + Drift tab + MCP Connect card
    h.env.setFetch(api.handler);
    const plCtx = h.makeCtx('#/plans');
    await plansView.mount(h.root, plCtx);
    await flushMicrotasks(12);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });

    // Status & risk filter controls
    const plStatus = h.root.querySelector('#pl-status');
    plStatus.value = 'pending';
    plStatus.dispatchEvent(new MiniEvent('change', { bubbles: true }));
    plStatus.value = '';
    plStatus.dispatchEvent(new MiniEvent('change', { bubbles: true }));

    // Resource badge for hosts navigates to security?tab=hosts
    const hostJump = [...h.root.querySelectorAll('[data-goto-view]')].find((b) => b.dataset.gotoView === 'security');
    hostJump?.click();
    assert.equal(h.navLog.at(-1).view, 'security');

    // Open New Proposal drawer -> check rationale label != rejection reason
    h.root.querySelector('#pl-new')?.click();
    await flushMicrotasks(8);
    const whyLabel = h.env.document.querySelector('label[for="np-why"]')?.textContent || '';
    assert.ok(!/reject/i.test(whyLabel), `New Proposal rationale label must not say Rejection reason: "${whyLabel}"`);
    const rtSel = h.env.document.querySelector('#np-rt');
    for (const rt of ['alert_rule', 'schedule', 'hosts', 'site']) {
      rtSel.value = rt;
      rtSel.dispatchEvent(new MiniEvent('change', { bubbles: true }));
    }
    h.env.document.querySelector('#np-name').value = 'api-gw';
    h.env.document.querySelector('#np-domain').value = 'gw.example.com';
    h.env.document.querySelector('#np-up').value = 'http://127.0.0.1:8080';
    h.env.document.querySelector('#np-go')?.click();
    await flushMicrotasks(14);

    // Reject modal + Undo revision
    h.root.querySelector('[data-reject="pl-1"]')?.click();
    await flushMicrotasks(8);
    h.env.document.querySelector('#rej-why').value = 'not needed';
    h.env.document.querySelector('#rej-go')?.click();
    await flushMicrotasks(14);

    // Drift & MCP tabs
    h.root.querySelector('#plans-tabs [data-tab="drift"]').click();
    await flushMicrotasks(14);
    assertViewInvariants(h.root, h.env, { standalone: true });
    h.root.querySelector('[data-adopt]')?.click();
    await flushMicrotasks(8);
    h.env.document.querySelector('[data-cfm="yes"]')?.click();
    await flushMicrotasks(14);

    h.root.querySelector('#plans-tabs [data-tab="mcp"]').click();
    await flushMicrotasks(14);
    assertViewInvariants(h.root, h.env, { standalone: true });
    h.root.querySelector('[data-mcp-client="codex"]')?.click();
    assert.ok(h.root.querySelector('.code-block').textContent.includes('[mcp_servers.keel]'));
    h.root.querySelector('[id$="-mint"]')?.click();
    await flushMicrotasks(14);
    assert.ok(h.root.querySelector('.code-block').textContent.includes('keel_secret_minted_12345'));
    h.cleanupAndVerifyZeroLeaks(plCtx);
  } finally {
    h.teardown();
  }
});

// ============================================================================
// 16 & 17. Audit/Alerts (search focus, single header listener, probe_down prefill) & Settings (theme sync, MCP)
// ============================================================================
test('views 16 & 17: audit-alerts.js preserves search focus & single header listener, prefills probe_down; settings.js syncs theme & MCP', async () => {
  const h = createHarness();
  try {
    const api = makeRichAPI();
    h.env.setFetch(api.handler);

    // 1. alerts?tab=rules&type=probe_down&target=pr-1 auto-opens prefilled Add Rule modal
    const alCtx = h.makeCtx('#/alerts?tab=rules&type=probe_down&target=pr-1');
    await auditAlertsView.mount(h.root, alCtx);
    await flushMicrotasks(10);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    const alTabs = h.root.querySelector('#alerts-tabs');
    assert.ok(alTabs.classList.contains('tabs-underline') && !alTabs.classList.contains('tabs'));
    assert.equal(h.env.document.querySelector('#r-type')?.value, 'probe_down');
    assert.equal(h.env.document.querySelector('#r-probe-sel')?.value, 'pr-1');
    closeAllOverlays({ restoreFocus: false, immediate: true });

    // Toggle rule twice, then click #ar-new-hdr -> must open EXACTLY 1 modal (zero duplicate listeners!)
    const toggleCb = h.root.querySelector('[data-ar-toggle="ar-1"]');
    toggleCb.checked = false;
    toggleCb.dispatchEvent(new MiniEvent('change', { bubbles: true }));
    await flushMicrotasks(10);
    h.root.querySelector('[data-ar-toggle="ar-1"]').checked = true;
    h.root.querySelector('[data-ar-toggle="ar-1"]').dispatchEvent(new MiniEvent('change', { bubbles: true }));
    await flushMicrotasks(10);
    h.root.querySelector('#ar-new-hdr').click();
    assert.equal(h.env.document.querySelectorAll('.modal-backdrop').length, 1, '#ar-new-hdr must not duplicate click listeners');
    closeAllOverlays({ restoreFocus: false, immediate: true });

    // Channels tab + create modal + test + Active/History tab
    h.root.querySelector('#alerts-tabs [data-tab="channels"]').click();
    await flushMicrotasks(10);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    h.root.querySelector('#ch-new-hdr')?.click();
    await flushMicrotasks(6);
    h.env.document.querySelector('#c-type').value = 'telegram';
    h.env.document.querySelector('#c-type').dispatchEvent(new MiniEvent('change', { bubbles: true }));
    h.env.document.querySelector('#c-name').value = 'Ops TG';
    h.env.document.querySelector('#c-url').value = 'https://api.telegram.org/bot123';
    h.env.document.querySelector('#c-chat').value = '-100123';
    h.env.document.querySelector('#modal-root form')?.dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
    await flushMicrotasks(10);
    h.root.querySelector('[data-ch-test="ch-1"]')?.click();
    await flushMicrotasks(8);

    h.root.querySelector('#alerts-tabs [data-tab="history"]').click();
    await flushMicrotasks(10);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });

    // Audit tab -> search preserves #aud-act input identity & focus, and #aud-verify-hdr fires ONLY 1 request after paginating!
    h.root.querySelector('#alerts-tabs [data-tab="audit"]').click();
    await flushMicrotasks(10);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    const searchInput = h.root.querySelector('#aud-act');
    searchInput.focus();
    searchInput.value = 'site.save';
    searchInput.dispatchEvent(new MiniEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushMicrotasks(10);
    assert.equal(h.root.querySelector('#aud-act'), searchInput, 'audit search must preserve #aud-act input element');
    assert.equal(h.env.document.activeElement, searchInput, 'audit search must preserve input focus');

    h.root.querySelector('#aud-next')?.click();
    await flushMicrotasks(10);
    h.root.querySelector('#aud-prev')?.click();
    await flushMicrotasks(10);
    api.state.auditVerifyCount = 0;
    h.root.querySelector('#aud-verify-hdr').click();
    await flushMicrotasks(10);
    assert.equal(api.state.auditVerifyCount, 1, '#aud-verify-hdr must fire exactly 1 verify call even after pagination/search');
    h.cleanupAndVerifyZeroLeaks(alCtx);

    // Empty rules & channels CTAs must be rendered
    h.env.setFetch(makeRichAPI({ empty: true }).handler);
    const alEmpty = h.makeCtx('#/alerts?tab=rules');
    await auditAlertsView.mount(h.root, alEmpty);
    await flushMicrotasks(10);
    assert.ok(h.root.querySelector('#ar-empty-add'), 'empty rules must render #ar-empty-add');
    h.root.querySelector('#alerts-tabs [data-tab="channels"]').click();
    await flushMicrotasks(10);
    assert.ok(h.root.querySelector('#ch-empty-add'), 'empty channels must render #ch-empty-add');
    h.cleanupAndVerifyZeroLeaks(alEmpty);

    // Settings: General theme sync + Security (TOTP, Password, User) + Tokens (create/revoke + MCP) + Sessions
    h.env.setFetch(api.handler);
    const stCtx = h.makeCtx('#/settings?tab=general');
    await settingsView.mount(h.root, stCtx);
    await flushMicrotasks(10);
    assertViewInvariants(h.root, h.env, { standalone: true });
    const themeSel = h.root.querySelector('#set-theme');
    themeSel.value = 'dark';
    themeSel.dispatchEvent(new MiniEvent('change', { bubbles: true }));
    assert.equal(h.themePrefLog.at(-1), 'dark');
    // External theme change event syncs dropdown!
    h.env.window.dispatchEvent(new MiniCustomEvent('keel:theme-change', { detail: { theme: 'light', pref: 'system' } }));
    assert.equal(themeSel.value, 'system', 'settings theme select must stay synced with keel:theme-change event');
    h.root.querySelector('#set-save')?.click();
    await flushMicrotasks(10);

    // Security tab (TOTP setup QR + Password modal + Add User modal)
    h.root.querySelector('#set-tabs [data-tab="security"]').click();
    await flushMicrotasks(10);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    h.root.querySelector('#totp-btn')?.click();
    await flushMicrotasks(10);
    assert.ok(h.env.document.querySelector('.qr-svg'), 'TOTP setup must render QR SVG');
    closeAllOverlays({ restoreFocus: false, immediate: true });
    h.root.querySelector('#pwd-btn')?.click();
    await flushMicrotasks(6);
    closeAllOverlays({ restoreFocus: false, immediate: true });
    h.root.querySelector('#usr-add')?.click();
    await flushMicrotasks(6);
    h.env.document.querySelector('#nu-user').value = 'auditor';
    h.env.document.querySelector('#nu-pass').value = 'StrongPass!99';
    h.env.document.querySelector('#modal-root form')?.dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
    await flushMicrotasks(10);

    // Tokens tab (create token + MCP card) & Sessions tab (revoke session)
    h.root.querySelector('#set-tabs [data-tab="tokens"]').click();
    await flushMicrotasks(10);
    assertViewInvariants(h.root, h.env, { standalone: true, expectXSSRaw: true });
    assert.ok(h.root.querySelector('[data-mcp-client="claude-code"]'), 'settings tokens tab must mount shared MCP connect card');
    h.root.querySelector('#tk-name').value = 'deploy-bot';
    h.root.querySelector('#tk-create')?.click();
    await flushMicrotasks(10);
    closeAllOverlays({ restoreFocus: false, immediate: true });
    h.root.querySelector('#set-tabs [data-tab="sessions"]').click();
    await flushMicrotasks(10);
    assertViewInvariants(h.root, h.env, { standalone: true });
    h.root.querySelector('[data-ses-del="ses-2"]')?.click();
    await flushMicrotasks(6);
    h.env.document.querySelector('[data-cfm="yes"]')?.click();
    await flushMicrotasks(10);
    h.cleanupAndVerifyZeroLeaks(stCtx);

    // Tokens empty CTA
    h.env.setFetch(makeRichAPI({ empty: true }).handler);
    const stEmpty = h.makeCtx('#/settings?tab=tokens');
    await settingsView.mount(h.root, stEmpty);
    await flushMicrotasks(10);
    assert.ok(h.root.querySelector('#tk-empty-create'), 'empty tokens tab must render #tk-empty-create CTA');
    h.cleanupAndVerifyZeroLeaks(stEmpty);
  } finally {
    h.teardown();
  }
});
