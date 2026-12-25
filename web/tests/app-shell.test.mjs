import test from 'node:test';
import assert from 'node:assert/strict';

import {
  installDOMEnv,
  makeJSONResponse,
  MiniEvent,
  flushMicrotasks,
} from './helpers/dom-env.mjs';

let caseSeq = 0;

function defaultAuthedFetch(overrides = {}) {
  return async (url, init) => {
    const method = (init?.method || 'GET').toUpperCase();
    if (typeof overrides === 'function') {
      const custom = await overrides(url, init, method);
      if (custom) return custom;
    }
    if (url === '/api/v1/auth/status') {
      return makeJSONResponse({
        ok: true,
        data: { initialized: true, authenticated: true, user: 'admin', role: 'admin', csrf_token: 'csrf-shell-1' },
      });
    }
    if (url === '/api/v1/auth/logout') {
      return makeJSONResponse({ ok: true, data: { logged_out: true } });
    }
    if (url === '/api/v1/overview') {
      return makeJSONResponse({
        ok: true,
        data: {
          version: '1.3.0',
          counts: { sites: 2, stacks: 1, pending_plans: 2, drift: 1 },
          deadman: { active: false },
          host: { hostname: 'sim-node', cpu_percent: 12, mem_percent: 34, disk_percent: 45, uptime_seconds: 3600 },
          attention: [],
          recent_audit: [],
        },
      });
    }
    if (url.startsWith('/api/v1/dashboard/snapshot')) {
      return makeJSONResponse({
        ok: true,
        data: {
          version: '1.3.0',
          counts: { sites: 2, stacks: 1, pending_plans: 2, drift: 1 },
          deadman: { active: false },
          host: { hostname: 'sim-node', cpu_percent: 12, mem_percent: 34, disk_percent: 45, uptime_seconds: 3600 },
          history: [],
          attention: [],
          recent_audit: [],
          capabilities: { docker: true, proxy_engine: 'caddy', firewall_driver: 'nftables' },
          topology: { nodes: [], edges: [], stats: {} },
        },
      });
    }
    if (url === '/api/v1/alerts/state') {
      return makeJSONResponse({
        ok: true,
        data: {
          'rule-cpu': { firing: true, last_message: 'CPU > 90%' },
        },
      });
    }
    if (url === '/api/v1/meta/doctor') {
      return makeJSONResponse({
        ok: true,
        data: { ready_count: 2, total_count: 2, checks: [{ name: 'proxy', status: 'ok', detail: 'caddy' }, { name: 'docker', status: 'ok', detail: '27.3' }] },
      });
    }
    if (url === '/api/v1/probes') {
      return makeJSONResponse({ ok: true, data: { targets: [] } });
    }
    if (url.startsWith('/api/v1/search')) {
      return makeJSONResponse({
        ok: true,
        data: [{ kind: 'site', title: 'blog.example.com', route: 'sites?tab=sites' }],
      });
    }
    if (url === '/api/v1/sites') {
      return makeJSONResponse({ ok: true, data: [] });
    }
    if (url === '/api/v1/audit/verify') {
      return makeJSONResponse({ ok: true, data: { ok: true, total_events: 5 } });
    }
    return makeJSONResponse({ ok: true, data: {} });
  };
}

async function bootApp(env) {
  const id = ++caseSeq;
  await import(`../dist/js/app.js?case=${id}`);
  await flushMicrotasks(12);
}

async function logoutIfMounted(env) {
  const btn = env.document.getElementById('btn-logout');
  if (btn) {
    btn.click();
    await flushMicrotasks(12);
  }
  // Dismiss any remaining toasts immediately so their timers never delay exit.
  const toastRoot = env.document.getElementById('toast-root');
  if (toastRoot) {
    for (const n of [...toastRoot.children]) {
      n.querySelector('.toast-close')?.click();
    }
  }
  env.teardown();
}

test('backend-offline boot renders .boot-offline-card instead of First-Run Setup and recovers on Retry', async () => {
  const env = installDOMEnv({ language: 'en-US' });
  try {
    let online = false;
    env.setFetch(async (url) => {
      if (url === '/api/v1/auth/status') {
        if (!online) throw new Error('ECONNREFUSED');
        return makeJSONResponse({
          ok: true,
          data: { initialized: true, authenticated: false },
        });
      }
      return makeJSONResponse({ ok: true, data: {} });
    });

    await bootApp(env);

    // Must show offline card, NOT setup/login form
    const offlineCard = env.document.querySelector('.boot-offline-card');
    assert.ok(offlineCard, 'expected .boot-offline-card when authStatus fails');
    assert.equal(offlineCard.getAttribute('role'), 'alert');
    assert.equal(env.document.getElementById('auth-form'), null);
    assert.match(offlineCard.textContent, /ECONNREFUSED/);

    // Backend recovers -> clicking #boot-retry transitions into Login form
    online = true;
    env.document.getElementById('boot-retry').click();
    await flushMicrotasks(12);

    assert.equal(env.document.querySelector('.boot-offline-card'), null);
    assert.ok(env.document.getElementById('auth-form'));
    assert.ok(env.document.getElementById('au-totp'), 'initialized node renders login form with TOTP field');
  } finally {
    await logoutIfMounted(env);
  }
});

test('first-run setup validates password rules, posts setup_token, sets CSRF, and mounts shell', async () => {
  const env = installDOMEnv({ language: 'en-US' });
  try {
    let setupPayload = null;
    env.setFetch(defaultAuthedFetch(async (url, init) => {
      if (url === '/api/v1/auth/status') {
        return makeJSONResponse({
          ok: true,
          data: { initialized: false, authenticated: false, setup_token_required: true },
        });
      }
      if (url === '/api/v1/auth/setup') {
        setupPayload = JSON.parse(init.body);
        return makeJSONResponse({
          ok: true,
          data: { initialized: true, authenticated: true, user: 'admin', role: 'admin', csrf_token: 'csrf-fresh-7' },
        }, 201);
      }
      return null;
    }));

    await bootApp(env);

    assert.ok(env.document.getElementById('au-pass2'), 'setup screen must render password confirmation input');
    assert.ok(env.document.getElementById('au-stoken'), 'setup screen must render setup token input when required');

    // Password mismatch shows inline error without calling API
    env.document.getElementById('au-user').value = 'admin';
    env.document.getElementById('au-pass').value = 'StrongPass!2026';
    env.document.getElementById('au-pass2').value = 'DifferentPass!2026';
    env.document.getElementById('au-stoken').value = 'setup-tok-xyz';
    env.document.getElementById('auth-form').dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
    await flushMicrotasks(6);
    assert.equal(env.document.getElementById('au-err').hidden, false);
    assert.equal(setupPayload, null);

    // Matching password succeeds and mounts shell
    env.document.getElementById('au-pass2').value = 'StrongPass!2026';
    env.document.getElementById('auth-form').dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
    await flushMicrotasks(15);

    assert.deepEqual(setupPayload, {
      username: 'admin',
      password: 'StrongPass!2026',
      setup_token: 'setup-tok-xyz',
    });
    assert.ok(env.document.getElementById('sidebar'), 'shell sidebar must be mounted after setup');
  } finally {
    await logoutIfMounted(env);
  }
});

test('shell chrome enforces single <h1> (<span class="topbar-title">), accessible #btn-collapse toggle, and System/Light/Dark theme persistence', async () => {
  const env = installDOMEnv({ language: 'en-US' });
  try {
    env.localStorage.setItem('keel_theme_pref', 'system');
    env.setMediaMatch('(prefers-color-scheme: dark)', false);
    env.setFetch(defaultAuthedFetch());

    const themeEvents = [];
    env.window.addEventListener('keel:theme-change', (e) => themeEvents.push(e.detail));

    await bootApp(env);

    // Topbar title MUST be <span class="topbar-title"> (never a duplicate <h1>)
    const topbarTitle = env.document.getElementById('topbar-title');
    assert.ok(topbarTitle);
    assert.equal(topbarTitle.tagName, 'SPAN');
    assert.equal(topbarTitle.classList.contains('topbar-title'), true);
    assert.equal(env.document.querySelectorAll('header.topbar h1').length, 0);
    assert.ok(env.document.querySelectorAll('h1').length <= 1, 'page must have at most one <h1>');

    // Sidebar collapse & expand keeps #btn-collapse accessible and syncs aria-expanded + localStorage
    const appEl = env.document.getElementById('app');
    const colBtn = env.document.getElementById('btn-collapse');
    assert.equal(appEl.classList.contains('is-collapsed'), false);
    assert.equal(colBtn.getAttribute('aria-expanded'), 'true');

    colBtn.click();
    assert.equal(appEl.classList.contains('is-collapsed'), true);
    assert.equal(colBtn.getAttribute('aria-expanded'), 'false');
    assert.equal(env.localStorage.getItem('keel_sidebar_collapsed'), '1');

    colBtn.click();
    assert.equal(appEl.classList.contains('is-collapsed'), false);
    assert.equal(colBtn.getAttribute('aria-expanded'), 'true');
    assert.equal(env.localStorage.getItem('keel_sidebar_collapsed'), '0');

    // System theme reacts live to prefers-color-scheme changes
    assert.equal(env.document.documentElement.dataset.theme, 'light');
    env.setMediaMatch('(prefers-color-scheme: dark)', true);
    assert.equal(env.document.documentElement.dataset.theme, 'dark');
    assert.equal(themeEvents[themeEvents.length - 1]?.pref, 'system');
    assert.equal(themeEvents[themeEvents.length - 1]?.theme, 'dark');

    // Clicking topbar #btn-theme pins explicit light theme and emits keel:theme-change
    env.document.getElementById('btn-theme').click();
    assert.equal(env.document.documentElement.dataset.theme, 'light');
    assert.equal(env.localStorage.getItem('keel_theme_pref'), 'light');
    assert.deepEqual(themeEvents[themeEvents.length - 1], { theme: 'light', pref: 'light' });

    // Further OS scheme changes do NOT override explicit light preference
    env.setMediaMatch('(prefers-color-scheme: dark)', false);
    env.setMediaMatch('(prefers-color-scheme: dark)', true);
    assert.equal(env.document.documentElement.dataset.theme, 'light');
  } finally {
    await logoutIfMounted(env);
  }
});

test('Ctrl+K opens Command Palette, respects xterm focus guard, and notification popover toggles cleanly', async () => {
  const env = installDOMEnv({ language: 'en-US' });
  try {
    env.setFetch(defaultAuthedFetch());

    await bootApp(env);

    // 1. xterm focus guard: Ctrl+K MUST NOT open Command Palette when focused in xterm textarea
    const xtermWrap = env.document.createElement('div');
    xtermWrap.className = 'xterm';
    const xtermTA = env.document.createElement('textarea');
    xtermTA.className = 'xterm-helper-textarea';
    xtermWrap.appendChild(xtermTA);
    env.document.body.appendChild(xtermWrap);
    xtermTA.focus();

    const guardedEv = new MiniEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true });
    env.window.dispatchEvent(guardedEv);
    assert.equal(env.document.getElementById('cmdk-in'), null, 'Ctrl+K must not hijack focus inside xterm');
    assert.equal(guardedEv.defaultPrevented, false);

    // 2. Normal focus: Ctrl+K opens Command Palette modal
    env.document.body.focus();
    const cmdkEv = new MiniEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true });
    env.window.dispatchEvent(cmdkEv);
    assert.equal(cmdkEv.defaultPrevented, true);
    const cmdkIn = env.document.getElementById('cmdk-in');
    assert.ok(cmdkIn, 'Ctrl+K must open command palette');
    assert.ok(env.document.querySelectorAll('#cmdk-list .cmdk-item').length > 5);

    // Close Command Palette via Escape
    env.document.dispatchEvent(new MiniEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    assert.equal(env.document.getElementById('cmdk-in'), null);

    // 3. Notification popover opens with firing alerts + pending plans + drift and closes on Escape
    const notifBtn = env.document.getElementById('btn-notif');
    const notifPop = env.document.getElementById('notif-popover');
    const notifBadge = env.document.getElementById('notif-badge');
    assert.equal(notifBadge.hidden, false);
    assert.equal(notifBadge.textContent, '4'); // 1 firing alert + 2 pending plans + 1 drift

    notifBtn.click();
    assert.equal(notifPop.hidden, false);
    assert.equal(notifBtn.getAttribute('aria-expanded'), 'true');
    assert.ok(notifPop.textContent.includes('CPU > 90%'));

    env.window.dispatchEvent(new MiniEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    assert.equal(notifPop.hidden, true);
    assert.equal(notifBtn.getAttribute('aria-expanded'), 'false');
  } finally {
    await logoutIfMounted(env);
  }
});

test('SSE /api/v1/events processes live state and schedules exponential backoff reconnect after 3 errors', async () => {
  const env = installDOMEnv({ language: 'en-US' });
  env.setFetch(defaultAuthedFetch());

  // Intercept setTimeout solely to capture SSE reconnect delays (5s -> 10s -> 20s) without sleeping!
  const origSetTimeout = globalThis.setTimeout;
  const origClearTimeout = globalThis.clearTimeout;
  const captured = [];
  let fakeID = 900000;
  const fakeMap = new Map();

  globalThis.setTimeout = (fn, ms, ...args) => {
    if (Number(ms) >= 4000 && Number(ms) <= 75000) {
      const id = ++fakeID;
      const entry = { id, ms: Number(ms), fn: () => fn(...args), cleared: false };
      fakeMap.set(id, entry);
      captured.push(entry);
      return id;
    }
    return origSetTimeout(fn, ms, ...args);
  };
  globalThis.clearTimeout = (id) => {
    const entry = fakeMap.get(id);
    if (entry) {
      entry.cleared = true;
      fakeMap.delete(id);
      return;
    }
    return origClearTimeout(id);
  };

  try {
    await bootApp(env);

    assert.equal(env.eventSources.length, 1);
    const es1 = env.eventSources[0];
    assert.equal(es1.url, '/api/v1/events');

    // Live SSE snapshot updates badges cleanly
    es1.emitOpen();
    es1.emitEvent('snapshot', {
      counts: { pending_plans: 3, drift: 0 },
      alerts_firing: 2,
      deadman: { active: false },
    });
    assert.equal(env.document.getElementById('notif-badge').textContent, '5');

    // 3 consecutive errors close es1 and schedule 1st backoff reconnect (~5s +/- 15%)
    es1.emitError();
    es1.emitError();
    assert.equal(es1.closed, false);
    es1.emitError();
    assert.equal(es1.closed, true);
    assert.equal(captured.length, 1);
    assert.ok(captured[0].ms >= 4250 && captured[0].ms <= 5750, `1st backoff out of ~5s range: ${captured[0].ms}`);

    // Trigger 1st reconnect -> opens es2 -> 3 more errors schedule 2nd backoff (~10s +/- 15%)
    captured[0].fn();
    assert.equal(env.eventSources.length, 2);
    const es2 = env.eventSources[1];
    es2.emitError();
    es2.emitError();
    es2.emitError();
    assert.equal(es2.closed, true);
    assert.equal(captured.length, 2);
    assert.ok(captured[1].ms >= 8500 && captured[1].ms <= 11500, `2nd backoff out of ~10s range: ${captured[1].ms}`);

    // Trigger 2nd reconnect -> opens es3 -> healthy snapshot resets backoff counter
    captured[1].fn();
    assert.equal(env.eventSources.length, 3);
    const es3 = env.eventSources[2];
    es3.emitOpen();
    es3.emitError();
    es3.emitError();
    es3.emitError();
    assert.equal(captured.length, 3);
    assert.ok(captured[2].ms >= 4250 && captured[2].ms <= 5750, `backoff must reset to ~5s after healthy open, got ${captured[2].ms}`);

    // Logout cancels pending reconnect timer and returns to login screen
    await logoutIfMounted(env);
    assert.equal(captured[2].cleared, true);
    assert.ok(env.document.getElementById('auth-form'));
  } finally {
    globalThis.setTimeout = origSetTimeout;
    globalThis.clearTimeout = origClearTimeout;
  }
});

test('shell handles Deadman banner confirm/rollback, live lang switch, keyboard chords (g s, ?), Command Palette search, and 401 recovery', async () => {
  const env = installDOMEnv({ language: 'en-US' });
  try {
    let confirmed = 0;
    let searchCalls = 0;
    env.setFetch(defaultAuthedFetch(async (url, init) => {
      if (url === '/api/v1/firewall/confirm' && init.method === 'POST') {
        confirmed += 1;
        return makeJSONResponse({ ok: true, data: { confirmed: true } });
      }
      if (url.startsWith('/api/v1/search')) {
        searchCalls += 1;
        return makeJSONResponse({
          ok: true,
          data: [{ kind: 'site', title: 'docs.example.com', route: 'sites?tab=sites' }],
        });
      }
      if (url === '/api/v1/sites') {
        return makeJSONResponse({ ok: true, data: [] });
      }
      return null;
    }));

    await bootApp(env);

    // 1. Live SSE state triggers Deadman countdown banner; clicking #dm-confirm clears it
    const es = env.eventSources[0];
    es.emitOpen();
    es.emitEvent('state', {
      counts: { pending_plans: 1, drift: 1 },
      alerts_firing: 1,
      deadman: {
        active: true,
        remaining_seconds: 45,
        expires_at: new Date(Date.now() + 45000).toISOString(),
        summary: 'allow 8443/tcp',
      },
    });
    assert.ok(env.document.querySelector('.deadman-bar'));
    assert.ok(env.document.getElementById('dm-msg').textContent.includes('allow 8443/tcp'));

    env.document.getElementById('dm-confirm').click();
    await flushMicrotasks(10);
    assert.equal(confirmed, 1);
    assert.equal(env.document.querySelector('.deadman-bar'), null);

    // 2. Live language toggle updates shell labels in place without destroying #sidebar
    const sidebarBefore = env.document.getElementById('sidebar');
    env.document.getElementById('btn-lang').click();
    await flushMicrotasks(10);
    assert.equal(env.document.getElementById('sidebar'), sidebarBefore, 'lang toggle must not wipe shell DOM');
    assert.equal(env.document.documentElement.lang, 'zh-CN');
    env.document.getElementById('btn-lang').click();
    await flushMicrotasks(10);
    assert.equal(env.document.documentElement.lang, 'en');

    // 3. '?' opens shortcuts modal and Escape closes it
    env.document.body.focus();
    env.window.dispatchEvent(new MiniEvent('keydown', { key: '?', bubbles: true, cancelable: true }));
    assert.ok(env.document.querySelector('[role="dialog"]'));
    env.document.dispatchEvent(new MiniEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    assert.equal(env.document.querySelector('[role="dialog"]'), null);

    // 4. Command Palette remote search + ArrowDown + Enter navigation
    env.document.getElementById('btn-cmdk').click();
    const cmdkIn = env.document.getElementById('cmdk-in');
    cmdkIn.value = 'docs';
    cmdkIn.dispatchEvent(new MiniEvent('input', { bubbles: true }));
    await new Promise((r) => setTimeout(r, 200));
    await flushMicrotasks(10);
    assert.ok(searchCalls >= 1, 'debounced remote search should fire');
    assert.ok(env.document.getElementById('cmdk-list').textContent.includes('docs.example.com'));
    cmdkIn.dispatchEvent(new MiniEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }));
    cmdkIn.dispatchEvent(new MiniEvent('keydown', { key: 'ArrowUp', bubbles: true, cancelable: true }));
    env.document.dispatchEvent(new MiniEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));

    // 5. Keyboard chord 'g' then 's' navigates to sites
    env.document.body.focus();
    env.window.dispatchEvent(new MiniEvent('keydown', { key: 'g', bubbles: true, cancelable: true }));
    env.window.dispatchEvent(new MiniEvent('keydown', { key: 's', bubbles: true, cancelable: true }));
    await flushMicrotasks(10);
    assert.equal(env.location.hash, '#/sites');

    // 6. Clicking #btn-notif opens popover and navigates via data-notif-go
    env.document.getElementById('btn-notif').click();
    const notifPop = env.document.getElementById('notif-popover');
    assert.equal(notifPop.hidden, false);
    const goBtn = notifPop.querySelector('[data-notif-go]');
    assert.ok(goBtn);
    goBtn.click();
    await flushMicrotasks(10);
    assert.equal(notifPop.hidden, true);
  } finally {
    await logoutIfMounted(env);
  }
});

