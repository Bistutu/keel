// Keel Persistent Application Shell, Lazy Router, Notification Center, Command Palette & Shortcuts.
// Zero dependencies, strict CSP, zero shell wipes on nav/theme/lang changes.

import { keelAPI, setCSRF, setUnauthorizedHandler } from './api.js';
import { createT, setLang, tp } from './i18n.js';
import { icon } from './icons.js';
import { createStore, createViewScope } from './core/store.js';
import { NAV_GROUPS, createRouter, parseRoute } from './core/router.js';
import {
  esc,
  asArray,
  setDOMLabels,
  setDOMTranslator,
  openModal,
  confirmDialog,
  hasOpenOverlay,
  closeAllOverlays,
  hasUnsavedChanges,
  platformShortcut,
  toast,
  withBusy,
  formatCountdown,
  bindCopyHandlers,
  animateHide,
  cancelAnimatedHide,
  prefersReducedMotion,
} from './core/dom.js';
import { setDiffLabels, bindDiffControls } from './core/diff.js';
import { keelLogo, errorCard, skeletonView } from './core/widgets.js';

const VIEW_LOADERS = {
  overview: () => import('./views/overview.js'),
  processes: () => import('./views/processes.js'),
  topology: () => import('./views/topology.js'),
  logs: () => import('./views/logs.js'),
  sites: () => import('./views/sites.js'),
  containers: () => import('./views/docker.js'),
  apps: () => import('./views/apps.js'),
  databases: () => import('./views/databases.js'),
  services: () => import('./views/services.js'),
  files: () => import('./views/files.js'),
  terminal: () => import('./views/terminal.js'),
  firewall: () => import('./views/firewall.js'),
  security: () => import('./views/security.js'),
  automation: () => import('./views/cron-backups.js'),
  plans: () => import('./views/plans.js'),
  alerts: () => import('./views/audit-alerts.js'),
  settings: () => import('./views/settings.js'),
};

const CHORD_ROUTES = {
  o: 'overview',
  p: 'processes',
  t: 'topology',
  l: 'logs',
  s: 'sites',
  c: 'containers',
  a: 'apps',
  d: 'databases',
  f: 'files',
  x: 'terminal',
  w: 'firewall',
  k: 'security',
  i: 'plans',
  b: 'automation',
};

const NOTIF_POLL_MS = 25000;
const SSE_BACKOFF_BASE_MS = 5000;
const SSE_BACKOFF_MAX_MS = 60000;

function safeStorageGet(k) {
  try { return localStorage.getItem(k); } catch { return null; }
}
function safeStorageSet(k, v) {
  try { localStorage.setItem(k, v); } catch { /* ignore */ }
}

function detectInitialLang() {
  const saved = safeStorageGet('keel_lang');
  if (saved === 'zh' || saved === 'en') return saved;
  const navLang = typeof navigator !== 'undefined' ? String(navigator.language || '') : '';
  if (!navLang) return 'zh';
  return navLang.toLowerCase().startsWith('zh') ? 'zh' : 'en';
}

function detectSystemTheme() {
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    try {
      return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    } catch { /* ignore */ }
  }
  return 'light';
}

function detectInitialThemePref() {
  const pref = safeStorageGet('keel_theme_pref');
  if (pref === 'system' || pref === 'light' || pref === 'dark') return pref;
  const legacy = safeStorageGet('keel_theme');
  if (legacy === 'light' || legacy === 'dark') return legacy;
  return 'system';
}

function resolveTheme(pref) {
  if (pref === 'light' || pref === 'dark') return pref;
  return detectSystemTheme();
}

const initialThemePref = detectInitialThemePref();

const store = createStore({
  themePref: initialThemePref,
  theme: resolveTheme(initialThemePref),
  lang: detectInitialLang(),
  sidebarCollapsed: safeStorageGet('keel_sidebar_collapsed') === '1',
  chartRange: safeStorageGet('keel_chart_range') || '1h',
  auth: { initialized: false, authenticated: false },
  route: parseRoute(location.hash),
  counts: {},
  alertStates: {},
  deadman: { active: false },
  connOk: true,
  version: '',
});

let shellMounted = false;
let backendOffline = false;
let backendOfflineErr = null;
let activeScope = null;
let lastMountedView = '';
let navGeneration = 0;
let deadmanTimer = null;
let deadmanExpiresAt = 0;
let deadmanTotalSec = 60;
let notifTimer = null;
let notifOpen = false;
let chordPending = false;
let chordTimer = null;

function t(key, params) {
  return createT(store.get('lang'))(key, params);
}
t.p = (count, oneKey, otherKey, vars = {}) => tp(count, oneKey, otherKey, vars, store.get('lang'));

function formatAuthError(err) {
  const status = Number(err?.status) || 0;
  const raw = String(err?.message || '');
  if (status === 401 || /^HTTP\s+401$/i.test(raw)) {
    return t('backendError', { msg: t('status.denied') });
  }
  if (status === 403 || /^HTTP\s+403$/i.test(raw)) {
    return t('backendError', { msg: t('status.denied') });
  }
  return raw || t('backendError', { msg: t('common.error') });
}

function syncLocale() {
  const lang = store.get('lang');
  setLang(lang);
  document.documentElement.lang = lang === 'en' ? 'en' : 'zh-CN';
  document.title = t('appTitle');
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
  document.querySelectorAll('[data-i18n]').forEach((node) => {
    const key = node.dataset.i18n;
    if (key) node.textContent = t(key);
  });
  document.querySelectorAll('[data-i18n-aria]').forEach((node) => {
    const key = node.dataset.i18nAria;
    if (!key) return;
    const translated = t(key);
    node.setAttribute('aria-label', translated !== key ? translated : t('appTitle'));
  });
}

function applyTheme(nextPref = null) {
  const pref = nextPref === 'system' || nextPref === 'light' || nextPref === 'dark'
    ? nextPref
    : (store.get('themePref') || 'system');
  const resolved = resolveTheme(pref);
  store.set({ themePref: pref, theme: resolved });
  document.documentElement.dataset.theme = resolved;
  safeStorageSet('keel_theme_pref', pref);
  safeStorageSet('keel_theme', resolved);
  const btn = document.getElementById('btn-theme') || document.getElementById('auth-theme');
  if (btn) {
    btn.innerHTML = icon(resolved === 'dark' ? 'sun' : 'moon', 15);
    btn.setAttribute('aria-label', t('ariaToggleTheme'));
    btn.title = t(resolved === 'dark' ? 'toggleThemeLight' : 'toggleThemeDark');
  }
  if (typeof window !== 'undefined' && typeof CustomEvent === 'function') {
    window.dispatchEvent(new CustomEvent('keel:theme-change', { detail: { theme: resolved, pref } }));
  }
}

function toggleTheme() {
  const next = store.get('theme') === 'dark' ? 'light' : 'dark';
  applyTheme(next);
}

if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
  try {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const onSysTheme = () => {
      if (store.get('themePref') === 'system') applyTheme('system');
    };
    if (typeof mq.addEventListener === 'function') mq.addEventListener('change', onSysTheme);
    else if (typeof mq.addListener === 'function') mq.addListener(onSysTheme);
  } catch { /* ignore */ }
}

let langSwitching = false;
function toggleLang() {
  if (langSwitching) return;
  langSwitching = true;
  try {
    const savedAuth = !shellMounted && !backendOffline
      ? {
          user: document.getElementById('au-user')?.value,
          pass: document.getElementById('au-pass')?.value,
          pass2: document.getElementById('au-pass2')?.value,
          totp: document.getElementById('au-totp')?.value,
          stoken: document.getElementById('au-stoken')?.value,
          showPass: document.getElementById('au-pass')?.type === 'text',
        }
      : null;
    const next = store.get('lang') === 'zh' ? 'en' : 'zh';
    store.set({ lang: next });
    safeStorageSet('keel_lang', next);
    syncLocale();
    if (shellMounted) {
      updateShellText();
      loadActiveView({ skipSkeleton: true });
    } else if (backendOffline) {
      renderOfflineScreen(backendOfflineErr);
    } else {
      renderAuthScreen(savedAuth);
    }
  } finally {
    langSwitching = false;
  }
}

const router = createRouter({
  shouldBlock: async () => {
    if (!hasUnsavedChanges()) return false;
    const discard = await confirmDialog({
      title: t('common.unsavedChanges'),
      message: t('common.discardLeave'),
      confirmLabel: t('common.discardBtn'),
      cancelLabel: t('cancel'),
      danger: true,
    });
    return !discard;
  },
  onChange: (next) => {
    store.set({ route: next });
    if (shellMounted) {
      closeNotifPopover({ immediate: true });
      updateActiveNav();
      loadActiveView();
    }
  },
});

function navigate(view, opts = {}) {
  closeMobileDrawer();
  closeNotifPopover({ immediate: true });
  return router.navigate(view, opts);
}

function closeMobileDrawer() {
  document.getElementById('sidebar')?.classList.remove('open');
  document.getElementById('sidebar-scrim')?.classList.remove('open');
}

function setConnStatus(ok) {
  store.set({ connOk: Boolean(ok) });
  const dot = document.getElementById('conn-dot');
  if (!dot) return;
  dot.className = `conn-dot${ok ? '' : ' is-error'}`;
  const label = t(ok ? 'common.connected' : 'common.disconnected');
  dot.title = label;
  dot.setAttribute('aria-label', label);
}

function closeNotifPopover({ immediate = false } = {}) {
  const wasOpen = notifOpen;
  notifOpen = false;
  const pop = document.getElementById('notif-popover');
  const btn = document.getElementById('btn-notif');
  if (btn) btn.setAttribute('aria-expanded', 'false');
  if (!pop) return;
  if (immediate || !wasOpen) {
    cancelAnimatedHide(pop);
    pop.classList.remove('is-closing');
    pop.hidden = true;
  } else {
    animateHide(pop, { cls: 'is-closing', fallbackMs: 140 });
  }
}

function firingAlertsList() {
  const states = store.get('alertStates') || {};
  return Object.entries(states)
    .filter(([, st]) => st && st.firing)
    .map(([id, st]) => ({ id, ...st }));
}

function renderNotifPopover() {
  const pop = document.getElementById('notif-popover');
  if (!pop) return;
  const counts = store.get('counts') || {};
  const dm = store.get('deadman') || {};
  const firing = firingAlertsList();
  const pending = Number(counts.pending_plans) || 0;
  const drift = Number(counts.drift) || 0;
  const items = [];

  if (dm.active) {
    items.push(`<button type="button" class="cmdk-item" data-notif-go="firewall">
      <span class="cmdk-item-left"><span class="dot danger"></span><span>${esc(t('att_firewall_deadman_title'))}</span></span>
      <span class="badge danger">${esc(t('status.active'))}</span>
    </button>`);
  }
  for (const a of firing.slice(0, 6)) {
    items.push(`<button type="button" class="cmdk-item" data-notif-go="alerts?tab=active">
      <span class="cmdk-item-left"><span class="dot danger"></span><span>${esc(a.last_message || a.id)}</span></span>
      <span class="badge danger">${esc(t('status.firing'))}</span>
    </button>`);
  }
  if (pending > 0) {
    items.push(`<button type="button" class="cmdk-item" data-notif-go="plans?tab=pending">
      <span class="cmdk-item-left"><span class="dot warn"></span><span>${esc(tp(pending, 'changesCount_one', 'changesCount_other', {}, store.get('lang')))}</span></span>
      <span class="badge warn">${esc(pending)}</span>
    </button>`);
  }
  if (drift > 0) {
    items.push(`<button type="button" class="cmdk-item" data-notif-go="plans?tab=drift">
      <span class="cmdk-item-left"><span class="dot warn"></span><span>${esc(tp(drift, 'editsCount_one', 'editsCount_other', {}, store.get('lang')))}</span></span>
      <span class="badge warn">${esc(drift)}</span>
    </button>`);
  }

  pop.innerHTML = `<div class="card-head">
    <span class="card-title">${esc(t('common.notifications'))}</span>
    <button type="button" class="btn btn-ghost btn-sm" id="notif-close">${esc(t('common.close'))}</button>
  </div>
  <div class="card-body stack-v">
    ${items.length ? items.join('') : `<div class="subtle text-sm">${esc(t('common.noNotifications'))}</div>`}
  </div>`;

  pop.querySelector('#notif-close')?.addEventListener('click', () => closeNotifPopover());
  pop.querySelectorAll('[data-notif-go]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const parsed = parseRoute(btn.dataset.notifGo || '#/overview');
      navigate(parsed.view, { id: parsed.id, params: parsed.params });
    });
  });
}

let notifVisHandler = null;
let eventsES = null;
let eventsVisHandler = null;
let eventsReconnectTimer = null;
let eventsRetryAttempt = 0;
let eventsConsecErrors = 0;
let eventsLive = false;
const EVENT_FALLBACK_THRESHOLD = 3;
const liveMetricListeners = new Set();

function subscribeLiveMetric(fn) {
  if (typeof fn !== 'function') return () => {};
  liveMetricListeners.add(fn);
  return () => liveMetricListeners.delete(fn);
}

function applyEventsState(payload) {
  if (!payload || typeof payload !== 'object') return;
  setConnStatus(true);
  const prevCounts = store.get('counts') || {};
  const nextCounts = {
    ...prevCounts,
    ...(payload.counts && typeof payload.counts === 'object' ? payload.counts : {}),
    active_alerts: Number(payload.alerts_firing) || 0,
  };
  store.set({ counts: nextCounts });
  if (payload.deadman) setDeadman(payload.deadman);
  updateNavBadges();
  if (notifOpen) renderNotifPopover();
}

function clearEventsReconnect() {
  if (eventsReconnectTimer !== null) {
    clearTimeout(eventsReconnectTimer);
    eventsReconnectTimer = null;
  }
}

function closeEventsSocket() {
  if (eventsES) {
    eventsES.close();
    eventsES = null;
  }
  eventsLive = false;
}

function scheduleEventsReconnect() {
  clearEventsReconnect();
  if (!store.get('auth')?.authenticated) return;
  if (typeof document !== 'undefined' && document.hidden) return;
  const base = Math.min(SSE_BACKOFF_MAX_MS, SSE_BACKOFF_BASE_MS * Math.pow(2, eventsRetryAttempt));
  const jittered = Math.round(base * (0.85 + Math.random() * 0.3));
  eventsRetryAttempt = Math.min(eventsRetryAttempt + 1, 6);
  eventsReconnectTimer = setTimeout(() => {
    eventsReconnectTimer = null;
    if (!store.get('auth')?.authenticated) return;
    if (typeof document !== 'undefined' && document.hidden) return;
    eventsConsecErrors = 0;
    openEventsSocket();
  }, jittered);
}

function openEventsSocket() {
  clearEventsReconnect();
  closeEventsSocket();
  if (!store.get('auth')?.authenticated) return;
  if (typeof EventSource !== 'function') return;
  if (typeof document !== 'undefined' && document.hidden) return;
  try {
    const es = new EventSource('/api/v1/events');
    eventsES = es;
    const markHealthy = () => {
      eventsConsecErrors = 0;
      eventsRetryAttempt = 0;
      clearEventsReconnect();
      eventsLive = true;
    };
    es.onopen = () => {
      if (eventsES !== es) return;
      markHealthy();
      setConnStatus(true);
    };
    es.addEventListener('snapshot', (ev) => {
      if (eventsES !== es) return;
      markHealthy();
      try {
        const data = JSON.parse(ev.data);
        applyEventsState(data);
        if (data?.metric) {
          for (const fn of [...liveMetricListeners]) {
            try { fn(data.metric); } catch { /* isolate listener */ }
          }
        }
      } catch { /* ignore malformed frame */ }
    });
    es.addEventListener('state', (ev) => {
      if (eventsES !== es) return;
      markHealthy();
      try {
        applyEventsState(JSON.parse(ev.data));
      } catch { /* ignore malformed frame */ }
    });
    es.addEventListener('metric', (ev) => {
      if (eventsES !== es) return;
      markHealthy();
      try {
        const metric = JSON.parse(ev.data);
        for (const fn of [...liveMetricListeners]) {
          try { fn(metric); } catch { /* isolate listener */ }
        }
      } catch { /* ignore malformed frame */ }
    });
    es.addEventListener('overflow', () => {
      if (eventsES !== es) return;
      void hydrateMeta({ skipOverview: true });
    });
    es.onerror = () => {
      if (eventsES !== es) return;
      eventsLive = false;
      eventsConsecErrors++;
      if (eventsConsecErrors >= EVENT_FALLBACK_THRESHOLD) {
        closeEventsSocket();
        scheduleEventsReconnect();
      }
    };
  } catch {
    eventsLive = false;
    scheduleEventsReconnect();
  }
}

function stopEventsStream() {
  clearEventsReconnect();
  closeEventsSocket();
  eventsConsecErrors = 0;
  eventsRetryAttempt = 0;
  if (eventsVisHandler && typeof document !== 'undefined') {
    document.removeEventListener('visibilitychange', eventsVisHandler);
    eventsVisHandler = null;
  }
}

function startEventsStream() {
  stopEventsStream();
  openEventsSocket();
  if (typeof document !== 'undefined') {
    eventsVisHandler = () => {
      if (document.hidden) {
        clearEventsReconnect();
        closeEventsSocket();
      } else {
        eventsConsecErrors = 0;
        eventsRetryAttempt = 0;
        openEventsSocket();
      }
    };
    document.addEventListener('visibilitychange', eventsVisHandler);
  }
}

function stopNotifPoller() {
  if (notifTimer) {
    clearInterval(notifTimer);
    notifTimer = null;
  }
  if (notifVisHandler && typeof document !== 'undefined') {
    document.removeEventListener('visibilitychange', notifVisHandler);
    notifVisHandler = null;
  }
}

function startNotifPoller() {
  stopNotifPoller();
  const runTick = () => {
    if (!store.get('auth')?.authenticated) return;
    if (typeof document !== 'undefined' && document.hidden) return;
    if (eventsLive) return;
    const cur = parseRoute(typeof location !== 'undefined' ? location.hash : '');
    const onOverviewLiveTab = cur.view === 'overview' && (!cur.params?.tab || cur.params.tab === 'overview');
    void hydrateMeta({ skipOverview: onOverviewLiveTab });
  };
  notifTimer = setInterval(runTick, NOTIF_POLL_MS);
  if (typeof document !== 'undefined') {
    notifVisHandler = () => {
      if (!document.hidden) runTick();
    };
    document.addEventListener('visibilitychange', notifVisHandler);
  }
}

setUnauthorizedHandler(() => {
  if (!store.get('auth')?.authenticated) return;
  store.set({ auth: { ...store.get('auth'), authenticated: false } });
  setCSRF('');
  clearDeadmanTimer();
  stopEventsStream();
  stopNotifPoller();
  closeNotifPopover({ immediate: true });
  closeAllOverlays({ restoreFocus: false, immediate: true });
  disposeActiveView();
  lastMountedView = '';
  shellMounted = false;
  renderAuthScreen();
});

function disposeActiveView() {
  if (activeScope) {
    activeScope.dispose();
    activeScope = null;
  }
}

// === Deadman Rollback Banner v2 (synced to server expires_at, never drifts) ===
function clearDeadmanTimer() {
  if (deadmanTimer) {
    clearInterval(deadmanTimer);
    deadmanTimer = null;
  }
}

function setDeadman(dm) {
  const next = dm && dm.active ? dm : { active: false };
  store.set({ deadman: next });
  clearDeadmanTimer();
  const slot = document.getElementById('deadman-slot');
  if (!slot) return;
  if (!next.active) {
    slot.innerHTML = '';
    updateNavBadges();
    return;
  }

  const parsedEnd = next.expires_at ? Date.parse(next.expires_at) : NaN;
  const fallbackSec = Math.max(0, Number(next.remaining_seconds) || 60);
  deadmanExpiresAt = Number.isFinite(parsedEnd) ? parsedEnd : Date.now() + fallbackSec * 1000;
  deadmanTotalSec = Math.max(fallbackSec, Math.ceil((deadmanExpiresAt - Date.now()) / 1000), 1);

  const paint = () => {
    const cd = formatCountdown(deadmanExpiresAt, Date.now());
    const msgEl = slot.querySelector('#dm-msg');
    const progEl = slot.querySelector('#dm-prog');
    if (msgEl) msgEl.textContent = t('deadmanBanner', { time: cd.text, summary: next.summary || '' });
    if (progEl) progEl.value = Math.max(0, Math.min(100, (cd.remainingSeconds / deadmanTotalSec) * 100));
    if (cd.expired) {
      clearDeadmanTimer();
      keelAPI.firewall().then((d) => {
        setDeadman(d?.deadman);
        if (store.get('route').view === 'firewall') loadActiveView({ skipSkeleton: true });
      }).catch(() => {});
    }
  };

  slot.innerHTML = `<div class="deadman-bar" role="alert">
    <div class="deadman-row">
      <span id="dm-msg"></span>
      <span class="spacer"></span>
      <button type="button" class="btn btn-sm btn-primary" id="dm-confirm">${esc(t('confirmKeep'))}</button>
      <button type="button" class="btn btn-sm btn-danger" id="dm-rollback">${esc(t('rollbackNow'))}</button>
    </div>
    <progress class="deadman-progress" id="dm-prog" max="100" value="100"></progress>
  </div>`;
  paint();

  slot.querySelector('#dm-confirm')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        await keelAPI.firewallConfirm();
        setDeadman({ active: false });
        toast(t('deadmanConfirmed'), 'ok');
        const v = store.get('route').view;
        if (v === 'firewall' || v === 'overview') loadActiveView({ skipSkeleton: true });
      } catch (err) {
        toast(err.message, 'error');
      }
    })
  );

  slot.querySelector('#dm-rollback')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    const ok = await confirmDialog({ title: t('rollbackNow'), message: t('fw.rollbackConfirm'), danger: true });
    if (!ok) return;
    withBusy(btn, async () => {
      try {
        await keelAPI.firewallRollback();
        setDeadman({ active: false });
        toast(t('deadmanRolledBack'), 'ok');
        const v = store.get('route').view;
        if (v === 'firewall' || v === 'overview') loadActiveView({ skipSkeleton: true });
      } catch (err) {
        toast(err.message, 'error');
      }
    });
  });

  deadmanTimer = setInterval(paint, 500);
  updateNavBadges();
}

// === Backend Offline Boot State ===
function renderOfflineScreen(err) {
  backendOffline = true;
  backendOfflineErr = err || null;
  const app = document.getElementById('app');
  if (!app) return;
  app.className = 'auth-screen';
  const detail = err?.message ? String(err.message) : '';
  app.innerHTML = `<div class="auth-card boot-offline-card" role="alert">
    <div class="auth-brand">
      ${keelLogo(34)}
      <div><h1>Keel</h1><div class="text-xs subtle">${esc(t('brandTag'))}</div></div>
    </div>
    <div class="auth-warning">${icon('alertTriangle', 15)}<span>${esc(t('backendOfflineTitle'))}</span></div>
    <p class="auth-sub">${esc(t('backendOfflineDesc'))}</p>
    ${detail ? `<pre class="code-block mb-md">${esc(detail)}</pre>` : ''}
    <button type="button" class="btn btn-primary auth-submit" id="boot-retry">${icon('refresh', 14)}<span>${esc(t('retry'))}</span></button>
    <div class="auth-foot">
      <span>${esc(t('authFooter'))}</span>
      <div class="row gap-xs">
        <button type="button" class="btn btn-ghost btn-sm" id="auth-lang">${store.get('lang') === 'zh' ? 'EN' : '中文'}</button>
        <button type="button" class="btn btn-ghost btn-icon sm" id="auth-theme" aria-label="${esc(t('ariaToggleTheme'))}">${icon(store.get('theme') === 'dark' ? 'sun' : 'moon', 15)}</button>
      </div>
    </div>
  </div>`;

  app.querySelector('#auth-lang')?.addEventListener('click', toggleLang);
  app.querySelector('#auth-theme')?.addEventListener('click', toggleTheme);
  app.querySelector('#boot-retry')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      await checkAuthAndBoot();
    })
  );
}

// === Auth & First-Run Setup Screen ===
function renderAuthScreen(saved = null) {
  backendOffline = false;
  backendOfflineErr = null;
  const auth = store.get('auth') || {};
  const isSetup = !auth.initialized;
  const app = document.getElementById('app');
  app.className = 'auth-screen';
  const warn = auth.bind_warning
    ? `<div class="auth-warning">${icon('alertTriangle', 15)}<span>${esc(auth.bind_warning)}</span></div>`
    : '';
  const needSetupToken = isSetup && auth.setup_token_required;
  const showPass = Boolean(saved?.showPass);
  const passType = showPass ? 'text' : 'password';
  const passToggleLabel = t(showPass ? 'auth.hidePassword' : 'auth.showPassword');

  app.innerHTML = `<div class="auth-card">
    <div class="auth-brand">
      ${keelLogo(34)}
      <div><h1>Keel</h1><div class="text-xs subtle">${esc(t('brandTag'))}</div></div>
    </div>
    ${warn}
    <h2 class="auth-heading">${esc(isSetup ? t('setupTitle') : t('loginTitle'))}</h2>
    <p class="auth-sub">${esc(isSetup ? t('setupSub') : t('loginSub'))}</p>
    <form id="auth-form">
      <div class="field"><label for="au-user">${esc(t('username'))}</label><input class="input" id="au-user" autocomplete="username" value="${esc(saved?.user !== undefined ? saved.user : (isSetup ? 'admin' : ''))}" required /></div>
      <div class="field">
        <label for="au-pass">${esc(t('password'))}</label>
        <div class="pw-wrap">
          <input class="input" id="au-pass" type="${passType}" value="${esc(saved?.pass || '')}" autocomplete="${isSetup ? 'new-password' : 'current-password'}" ${isSetup ? 'minlength="8"' : ''} placeholder="${esc(isSetup ? t('passwordMinHint') : '')}" required />
          <button type="button" class="btn btn-ghost btn-icon sm pw-toggle" id="au-pass-vis" aria-label="${esc(passToggleLabel)}" title="${esc(passToggleLabel)}" aria-pressed="${showPass ? 'true' : 'false'}">${icon(showPass ? 'eyeOff' : 'eye', 15)}</button>
        </div>
        ${isSetup ? `<div class="text-xs subtle">${esc(t('passwordMinHint'))}</div>` : ''}
      </div>
      ${isSetup ? `<div class="field"><label for="au-pass2">${esc(t('passwordConfirm'))}</label><input class="input" id="au-pass2" type="${passType}" value="${esc(saved?.pass2 || '')}" autocomplete="new-password" minlength="8" required /></div>` : `<div class="field"><label for="au-totp">${esc(t('totp'))}</label><input class="input mono" id="au-totp" value="${esc(saved?.totp || '')}" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" /></div>`}
      ${needSetupToken ? `<div class="field"><label for="au-stoken">KEEL_SETUP_TOKEN</label><input class="input mono" id="au-stoken" value="${esc(saved?.stoken || '')}" autocomplete="off" required /></div>` : ''}
      <div class="field-error" id="au-err" role="alert" hidden></div>
      <button class="btn btn-primary auth-submit" id="au-submit" type="submit">${esc(isSetup ? t('setupBtn') : t('loginBtn'))}</button>
    </form>
    <div class="auth-foot">
      <span>${esc(t('authFooter'))}</span>
      <div class="row gap-xs">
        <button type="button" class="btn btn-ghost btn-sm" id="auth-lang">${store.get('lang') === 'zh' ? 'EN' : '中文'}</button>
        <button type="button" class="btn btn-ghost btn-icon sm" id="auth-theme" aria-label="${esc(t('ariaToggleTheme'))}">${icon(store.get('theme') === 'dark' ? 'sun' : 'moon', 15)}</button>
      </div>
    </div>
  </div>`;

  app.querySelector('#auth-lang')?.addEventListener('click', toggleLang);
  app.querySelector('#auth-theme')?.addEventListener('click', toggleTheme);
  app.querySelector('#au-pass-vis')?.addEventListener('click', (e) => {
    const passIn = app.querySelector('#au-pass');
    const pass2In = app.querySelector('#au-pass2');
    if (!passIn) return;
    const show = passIn.type === 'password';
    passIn.type = show ? 'text' : 'password';
    if (pass2In) pass2In.type = show ? 'text' : 'password';
    const nextLbl = t(show ? 'auth.hidePassword' : 'auth.showPassword');
    e.currentTarget.setAttribute('aria-pressed', show ? 'true' : 'false');
    e.currentTarget.setAttribute('aria-label', nextLbl);
    e.currentTarget.title = nextLbl;
    e.currentTarget.innerHTML = icon(show ? 'eyeOff' : 'eye', 15);
  });
  app.querySelector('#auth-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const errEl = app.querySelector('#au-err');
    errEl.hidden = true;
    const submitBtn = app.querySelector('#au-submit');
    withBusy(submitBtn, async () => {
      try {
        const username = app.querySelector('#au-user').value.trim();
        const password = app.querySelector('#au-pass').value;
        if (isSetup) {
          const pass2 = app.querySelector('#au-pass2').value;
          if (password.length < 8) {
            errEl.textContent = t('passwordMinHint');
            errEl.hidden = false;
            return;
          }
          if (password !== pass2) {
            errEl.textContent = t('passwordMismatch');
            errEl.hidden = false;
            return;
          }
        }
        const body = { username, password };
        if (!isSetup) {
          const totp = app.querySelector('#au-totp')?.value?.trim();
          if (totp) body.totp_code = totp;
        }
        const stoken = app.querySelector('#au-stoken')?.value?.trim();
        if (stoken) body.setup_token = stoken;

        const data = isSetup ? await keelAPI.setup(body) : await keelAPI.login(body);
        store.set({ auth: data });
        setCSRF(data.csrf_token);
        toast(isSetup ? t('setupDone') : t('loginDone'), 'ok');
        mountShell();
        hydrateMeta();
        startEventsStream();
        startNotifPoller();
        loadActiveView();
      } catch (err) {
        errEl.textContent = formatAuthError(err);
        errEl.hidden = false;
      }
    });
  });
}

// === Persistent Non-Destructive Shell ===
function buildNavHTML() {
  const curView = store.get('route').view;
  return NAV_GROUPS.map(
    (g) => `<div class="nav-group" data-group-key="${g.key}">${esc(t(g.key))}</div>${g.items
      .map(
        (id) => `<button type="button" class="nav-btn${curView === id ? ' active' : ''}" data-nav="${id}" title="${esc(t('nav_' + id))}">${icon(id, 15)}<span class="nav-label">${esc(t('nav_' + id))}</span><span class="nav-badge" data-badge="${id}" hidden></span></button>`
      )
      .join('')}`
  ).join('');
}

function mountShell() {
  backendOffline = false;
  backendOfflineErr = null;
  const app = document.getElementById('app');
  const collapsed = store.get('sidebarCollapsed');
  const shortcutLabel = platformShortcut('K');
  app.className = `shell${collapsed ? ' is-collapsed' : ''}`;
  app.innerHTML = `
    <div class="sidebar-scrim" id="sidebar-scrim"></div>
    <aside class="sidebar" id="sidebar" aria-label="${esc(t('ariaNavigation'))}">
      <div class="brand">
        ${keelLogo(24)}
        <div class="brand-text">
          <div class="brand-name">Keel</div>
          <div class="brand-tag" id="brand-tag">${esc(t('brandTag'))}</div>
        </div>
        <button type="button" class="btn btn-ghost btn-icon sm sidebar-collapse-btn" id="btn-collapse" aria-expanded="${collapsed ? 'false' : 'true'}" title="${esc(t(collapsed ? 'expandSidebar' : 'collapseSidebar'))}" aria-label="${esc(t(collapsed ? 'expandSidebar' : 'collapseSidebar'))}">${icon('sidebar', 14)}</button>
      </div>
      <nav class="nav" id="sidebar-nav">${buildNavHTML()}</nav>
      <div class="sidebar-foot">
        <span class="mono truncate sidebar-user">${esc(store.get('auth')?.user || 'admin')}</span>
        <button type="button" class="btn btn-ghost btn-sm" id="btn-logout" title="${esc(t('logout'))}">${icon('logout', 14)}<span class="nav-label">${esc(t('logout'))}</span></button>
      </div>
    </aside>
    <div class="main-col">
      <header class="topbar">
        <button type="button" class="btn btn-ghost btn-icon sm menu-toggle" id="btn-menu" aria-label="${esc(t('ariaMenu'))}">${icon('menu', 18)}</button>
        <span class="topbar-brand-mini">${keelLogo(22)}</span>
        <div class="topbar-breadcrumb">
          <span class="topbar-title" id="topbar-title">${esc(t('nav_' + store.get('route').view))}</span>
          <span class="topbar-sub" id="topbar-sub"></span>
        </div>
        <div class="topbar-spacer"></div>
        <span class="conn-dot" id="conn-dot" role="status" aria-live="polite" title="${esc(t('common.connected'))}" aria-label="${esc(t('common.connected'))}"></span>
        <button type="button" class="cmdk-trigger" id="btn-cmdk">${icon('search', 13)}<span class="cmdk-label" id="cmdk-label">${esc(t('searchCmd'))}</span><span class="kbd kbd-desktop">${esc(shortcutLabel)}</span></button>
        <div class="bell-wrap" id="notif-wrap">
          <button type="button" class="bell-btn" id="btn-notif" aria-label="${esc(t('common.notifications'))}" aria-expanded="false" aria-controls="notif-popover">${icon('bell', 16)}<span class="bell-badge" id="notif-badge" hidden></span></button>
          <div class="notif-popover" id="notif-popover" role="region" aria-label="${esc(t('common.notifications'))}" hidden></div>
        </div>
        <button type="button" class="btn btn-ghost btn-sm" id="btn-lang">${store.get('lang') === 'zh' ? 'EN' : '中文'}</button>
        <button type="button" class="btn btn-ghost btn-icon sm" id="btn-theme" aria-label="${esc(t('ariaToggleTheme'))}">${icon(store.get('theme') === 'dark' ? 'sun' : 'moon', 15)}</button>
      </header>
      <div id="deadman-slot"></div>
      <main class="content" id="view-root" tabindex="-1"></main>
    </div>
  `;

  app.querySelector('#btn-menu')?.addEventListener('click', () => {
    app.querySelector('#sidebar')?.classList.toggle('open');
    app.querySelector('#sidebar-scrim')?.classList.toggle('open');
  });
  app.querySelector('#sidebar-scrim')?.addEventListener('click', closeMobileDrawer);
  app.querySelector('#btn-collapse')?.addEventListener('click', (e) => {
    const next = !store.get('sidebarCollapsed');
    store.set({ sidebarCollapsed: next });
    safeStorageSet('keel_sidebar_collapsed', next ? '1' : '0');
    app.classList.toggle('is-collapsed', next);
    const lbl = t(next ? 'expandSidebar' : 'collapseSidebar');
    e.currentTarget.title = lbl;
    e.currentTarget.setAttribute('aria-label', lbl);
    e.currentTarget.setAttribute('aria-expanded', next ? 'false' : 'true');
  });
  app.querySelector('#sidebar-nav')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-nav]');
    if (btn) navigate(btn.dataset.nav);
  });
  app.querySelector('#btn-cmdk')?.addEventListener('click', openCommandPalette);
  app.querySelector('#btn-notif')?.addEventListener('click', (e) => {
    e.stopPropagation();
    const pop = document.getElementById('notif-popover');
    if (notifOpen) {
      closeNotifPopover();
      return;
    }
    notifOpen = true;
    if (pop) {
      cancelAnimatedHide(pop);
      pop.classList.remove('is-closing');
      pop.hidden = false;
      renderNotifPopover();
    }
    e.currentTarget.setAttribute('aria-expanded', 'true');
  });
  app.querySelector('#btn-lang')?.addEventListener('click', toggleLang);
  app.querySelector('#btn-theme')?.addEventListener('click', toggleTheme);
  app.querySelector('#btn-logout')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        await keelAPI.logout();
      } catch { /* clear local session regardless */ }
      clearDeadmanTimer();
      stopEventsStream();
      stopNotifPoller();
      closeNotifPopover({ immediate: true });
      closeAllOverlays({ restoreFocus: false, immediate: true });
      disposeActiveView();
      lastMountedView = '';
      setCSRF('');
      store.set({ auth: { initialized: true, authenticated: false }, deadman: { active: false }, alertStates: {} });
      shellMounted = false;
      renderAuthScreen();
    })
  );

  shellMounted = true;
  updateNavBadges();
}

function updateShellText() {
  const set = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
  set('brand-tag', t('brandTag'));
  set('cmdk-label', t('searchCmd'));
  set('btn-lang', store.get('lang') === 'zh' ? 'EN' : '中文');
  set('topbar-title', t('nav_' + store.get('route').view));
  document.getElementById('sidebar')?.setAttribute('aria-label', t('ariaNavigation'));
  document.getElementById('btn-menu')?.setAttribute('aria-label', t('ariaMenu'));
  document.getElementById('btn-notif')?.setAttribute('aria-label', t('common.notifications'));
  document.getElementById('notif-popover')?.setAttribute('aria-label', t('common.notifications'));
  const themeBtn = document.getElementById('btn-theme');
  if (themeBtn) {
    themeBtn.setAttribute('aria-label', t('ariaToggleTheme'));
    themeBtn.title = t(store.get('theme') === 'dark' ? 'toggleThemeLight' : 'toggleThemeDark');
  }
  document.querySelectorAll('[data-group-key]').forEach((el) => { el.textContent = t(el.dataset.groupKey); });
  document.querySelectorAll('[data-nav]').forEach((btn) => {
    const id = btn.dataset.nav;
    const lbl = btn.querySelector('.nav-label');
    if (lbl) lbl.textContent = t('nav_' + id);
    btn.title = t('nav_' + id);
  });
  const logoutLbl = document.querySelector('#btn-logout .nav-label');
  if (logoutLbl) logoutLbl.textContent = t('logout');
  const colBtn = document.getElementById('btn-collapse');
  if (colBtn) {
    const collapsed = store.get('sidebarCollapsed');
    const cLbl = t(collapsed ? 'expandSidebar' : 'collapseSidebar');
    colBtn.title = cLbl;
    colBtn.setAttribute('aria-label', cLbl);
    colBtn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
  }
  setConnStatus(store.get('connOk'));
  if (notifOpen) renderNotifPopover();
}

async function hydrateMeta({ skipOverview = false } = {}) {
  try {
    const [ov, alertStates] = await Promise.all([
      skipOverview ? Promise.resolve(null) : keelAPI.overview(),
      keelAPI.alertState().catch(() => null),
    ]);
    setConnStatus(true);
    const patch = {};
    if (ov) {
      patch.counts = { ...(ov.counts || {}) };
      patch.version = ov.version || store.get('version');
      if (ov.deadman) setDeadman(ov.deadman);
    }
    if (alertStates && typeof alertStates === 'object') {
      patch.alertStates = alertStates;
      const firingCount = Object.values(alertStates).filter((st) => st && st.firing).length;
      patch.counts = { ...(patch.counts || store.get('counts') || {}), active_alerts: firingCount };
    }
    if (Object.keys(patch).length > 0) store.set(patch);
    updateNavBadges();
    if (notifOpen) renderNotifPopover();
  } catch {
    setConnStatus(false);
  }
}

function updateActiveNav() {
  const cur = store.get('route').view;
  const navHighlight = cur === 'processes' || cur === 'topology' ? 'overview' : cur;
  document.querySelectorAll('[data-nav]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.nav === navHighlight);
  });
  const title = document.getElementById('topbar-title');
  if (title) title.textContent = t('nav_' + cur);
}

function updateNavBadges() {
  const counts = store.get('counts') || {};
  const dm = store.get('deadman') || {};
  const setBadge = (id, value, kind = '') => {
    const el = document.querySelector(`[data-badge="${id}"]`);
    if (!el) return;
    if (!value) {
      el.hidden = true;
      return;
    }
    el.hidden = false;
    el.textContent = String(value);
    el.className = `nav-badge${kind ? ' ' + kind : ''}`;
  };
  const pending = Number(counts.pending_plans) || 0;
  const drift = Number(counts.drift) || 0;
  const firing = Number(counts.active_alerts) || firingAlertsList().length;
  const planTotal = pending + drift;
  setBadge('plans', planTotal > 0 ? planTotal : 0, 'warn');
  setBadge('firewall', dm.active ? '!' : 0, 'danger');
  setBadge('alerts', firing > 0 ? firing : 0, 'danger');

  const notifTotal = firing + planTotal + (dm.active ? 1 : 0);
  const notifBadge = document.getElementById('notif-badge');
  if (notifBadge) {
    notifBadge.hidden = notifTotal === 0;
    notifBadge.textContent = notifTotal > 99 ? '99+' : String(notifTotal);
  }
  const sub = document.getElementById('topbar-sub');
  if (sub && store.get('version')) sub.textContent = `v${store.get('version')}`;
}

function playViewEnter(root) {
  if (!root || prefersReducedMotion()) return;
  root.classList.remove('view-enter');
  void root.offsetWidth;
  root.classList.add('view-enter');
  root.addEventListener('animationend', () => root.classList.remove('view-enter'), { once: true });
}

async function loadActiveView({ skipSkeleton = false } = {}) {
  const root = document.getElementById('view-root');
  if (!root) return;
  const route = store.get('route');
  const myGen = ++navGeneration;
  const isRouteSwitch = lastMountedView !== route.view;
  const showSkeleton = !skipSkeleton && isRouteSwitch;
  disposeActiveView();
  activeScope = createViewScope();
  if (showSkeleton) {
    const skelKind = route.view === 'overview' ? 'overview' : route.view === 'apps' ? 'grid' : 'table';
    root.innerHTML = skeletonView(skelKind);
  }

  const ctx = {
    t,
    store,
    route,
    scope: activeScope,
    navigate,
    refresh: () => loadActiveView({ skipSkeleton: true }),
    setDeadman,
    setThemePref: (pref) => applyTheme(pref),
    updateMeta: (patch) => {
      if (patch?.counts) store.set({ counts: patch.counts });
      if (patch?.version) store.set({ version: patch.version });
      if (patch?.deadman) setDeadman(patch.deadman);
      if (patch?.connOk !== undefined) setConnStatus(patch.connOk);
      updateNavBadges();
      if (notifOpen) renderNotifPopover();
    },
    lang: () => store.get('lang'),
    onLiveMetric: subscribeLiveMetric,
    isEventsLive: () => eventsLive,
  };

  try {
    const loader = VIEW_LOADERS[route.view] || VIEW_LOADERS.overview;
    const mod = await loader();
    if (myGen !== navGeneration || activeScope.signal.aborted) return;
    await mod.mount(root, ctx);
    if (myGen !== navGeneration) return;
    lastMountedView = route.view;
    if (isRouteSwitch || !skipSkeleton) playViewEnter(root);
    bindCopyHandlers(root);
    bindDiffControls(root);
  } catch (err) {
    if (err?.name === 'AbortError' || myGen !== navGeneration) return;
    root.innerHTML = errorCard({ message: err.message, code: err.code, retryLabel: t('retry') });
    root.querySelector('[data-retry-view]')?.addEventListener('click', () => loadActiveView());
  }
}

function searchGroupLabel(kind) {
  const k = String(kind || '').toLowerCase();
  if (k === 'site' || k === 'cert' || k === 'acme') return t('nav_sites');
  if (k === 'stack' || k === 'container') return t('nav_containers');
  if (k === 'service') return t('nav_services');
  if (k === 'db' || k === 'database') return t('nav_databases');
  if (k === 'plan' || k === 'drift') return t('nav_plans');
  if (k === 'probe') return t('nav_probes');
  if (k === 'alert' || k === 'rule' || k === 'channel') return t('nav_alerts');
  if (k === 'backup' || k === 'schedule') return t('nav_automation');
  if (k === 'file') return t('nav_files');
  return t('common.search');
}

// === Global Command Palette (keyboard arrows + AbortController search + executable quick actions) ===
function openCommandPalette() {
  const quickGroup = t('groupControl');
  const baseItems = [
    { group: quickGroup, label: t('quickNewSite'), keywords: 'new create site website', icon: 'plus', run: () => navigate('sites', { params: { action: 'new' } }) },
    { group: quickGroup, label: t('quickAppStore'), keywords: 'apps store deploy', icon: 'apps', run: () => navigate('apps') },
    { group: quickGroup, label: t('runNow') + ' · ' + t('tabBackups'), keywords: 'backup s3 archive run', icon: 'backups', run: () => navigate('automation', { params: { tab: 'backups' } }) },
    {
      group: quickGroup,
      label: t('audit.verifyBtn'),
      keywords: 'audit verify chain hash integrity',
      icon: 'checkCircle',
      run: async () => {
        try {
          const rep = await keelAPI.auditVerify();
          if (rep?.ok) toast(`${t('audit.stateOk')} (${rep.total_events || 0})`, 'ok');
          else toast(`${t('audit.stateTampered')}: ${rep?.reason || ''}`, 'error');
          navigate('alerts', { params: { tab: 'audit' } });
        } catch (err) {
          toast(err.message, 'error');
        }
      },
    },
    { group: quickGroup, label: t('nav_terminal'), keywords: 'terminal shell ssh console', icon: 'terminal', run: () => navigate('terminal') },
    { group: quickGroup, label: t(store.get('theme') === 'dark' ? 'toggleThemeLight' : 'toggleThemeDark'), keywords: 'theme dark light', icon: 'sun', run: toggleTheme },
    { group: quickGroup, label: store.get('lang') === 'zh' ? 'English' : '中文', keywords: 'language i18n zh en', icon: 'sites', run: toggleLang },
    ...NAV_GROUPS.flatMap((g) =>
      g.items.map((id) => ({ group: t(g.key), label: t('nav_' + id), keywords: id, icon: id, run: () => navigate(id) }))
    ),
  ];

  let items = [...baseItems];
  let activeIdx = 0;
  let searchTimer = null;
  let searchAbort = null;
  let searchGen = 0;

  openModal({
    title: t('searchCmd'),
    size: 'sm',
    initialFocus: '#cmdk-in',
    bodyHTML: `<input class="input" id="cmdk-in" placeholder="${esc(t('searchPlaceholder'))}" autocomplete="off" /><div class="cmdk-list" id="cmdk-list" role="listbox"></div>`,
    onMount: (root, close) => {
      const inp = root.querySelector('#cmdk-in');
      const listEl = root.querySelector('#cmdk-list');

      const filtered = () => {
        const q = inp.value.trim().toLowerCase();
        if (!q) return items;
        return items.filter(
          (it) =>
            String(it.label).toLowerCase().includes(q) ||
            String(it.keywords || '').toLowerCase().includes(q) ||
            String(it.group || '').toLowerCase().includes(q)
        );
      };

      const render = () => {
        const list = filtered();
        if (list.length === 0) {
          listEl.innerHTML = `<div class="empty">${esc(t('noResults'))}</div>`;
          return;
        }
        if (activeIdx >= list.length) activeIdx = 0;
        let lastGroup = '';
        listEl.innerHTML = list
          .map((m, i) => {
            const hdr = m.group !== lastGroup ? `<div class="cmdk-group">${esc(m.group)}</div>` : '';
            lastGroup = m.group;
            return `${hdr}<button type="button" class="cmdk-item${i === activeIdx ? ' is-active' : ''}" role="option" data-idx="${i}"><span class="cmdk-item-left">${icon(m.icon || 'chevronRight', 14)}<span>${esc(m.label)}</span></span><span class="kbd">↵</span></button>`;
          })
          .join('');
        listEl.querySelectorAll('[data-idx]').forEach((btn) => {
          btn.addEventListener('click', () => {
            const target = list[Number(btn.dataset.idx)];
            close();
            target?.run();
          });
        });
        listEl.querySelector('.cmdk-item.is-active')?.scrollIntoView({ block: 'nearest' });
      };

      inp.addEventListener('keydown', (e) => {
        const list = filtered();
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          activeIdx = list.length ? (activeIdx + 1) % list.length : 0;
          render();
        } else if (e.key === 'ArrowUp') {
          e.preventDefault();
          activeIdx = list.length ? (activeIdx - 1 + list.length) % list.length : 0;
          render();
        } else if (e.key === 'Enter' && list[activeIdx]) {
          e.preventDefault();
          const chosen = list[activeIdx];
          close();
          chosen.run();
        }
      });

      inp.addEventListener('input', () => {
        activeIdx = 0;
        render();
        clearTimeout(searchTimer);
        if (searchAbort) {
          searchAbort.abort();
          searchAbort = null;
        }
        const myGen = ++searchGen;
        const q = inp.value.trim();
        if (q.length < 2) {
          items = [...baseItems];
          render();
          return;
        }
        searchTimer = setTimeout(async () => {
          const ctrl = new AbortController();
          searchAbort = ctrl;
          try {
            const hits = asArray(await keelAPI.search(q, ctrl.signal));
            if (myGen !== searchGen || ctrl.signal.aborted) return;
            const remote = hits.map((h) => ({
              group: searchGroupLabel(h.kind || h.category),
              label: h.title || h.label || h.name,
              keywords: `${h.kind || ''} ${h.subtitle || ''} ${h.title || ''}`,
              icon: h.kind === 'site' ? 'sites' : h.kind === 'stack' ? 'containers' : h.kind === 'plan' ? 'plans' : h.kind === 'file' ? 'file' : h.kind === 'probe' ? 'activity' : 'search',
              run: () => {
                const parsed = parseRoute(h.route || '#/overview');
                navigate(parsed.view, { id: parsed.id, params: parsed.params });
              },
            }));
            items = [...baseItems, ...remote];
            render();
          } catch { /* abort or fallback to base items silently */ }
        }, 160);
      });

      render();
    },
    onClose: () => {
      clearTimeout(searchTimer);
      if (searchAbort) {
        searchAbort.abort();
        searchAbort = null;
      }
    },
  });
}

function openShortcutsModal() {
  const rows = [
    [platformShortcut('K'), t('searchCmd')],
    ['g o', t('nav_overview')],
    ['g p', t('nav_processes')],
    ['g t', t('nav_topology')],
    ['g l', t('nav_logs')],
    ['g s', t('nav_sites')],
    ['g c', t('nav_containers')],
    ['g a', t('nav_apps')],
    ['g d', t('nav_databases')],
    ['g f', t('nav_files')],
    ['g x', t('nav_terminal')],
    ['g w', t('nav_firewall')],
    ['g k', t('nav_security')],
    ['g i', t('nav_plans')],
    ['g b', t('nav_automation')],
    ['?', t('shortcutsTitle')],
    ['Escape', t('close')],
  ];
  openModal({
    title: t('shortcutsTitle'),
    size: 'sm',
    bodyHTML: `<div class="table-wrap"><table><tbody>${rows.map(([k, l]) => `<tr><td><span class="kbd">${esc(k)}</span></td><td>${esc(l)}</td></tr>`).join('')}</tbody></table></div>`,
  });
}

function isTerminalFocused() {
  const active = document.activeElement;
  if (!active) return false;
  if (active.classList?.contains('xterm-helper-textarea')) return true;
  return Boolean(active.closest?.('.xterm, .term-xterm-wrap'));
}

document.addEventListener('click', (e) => {
  if (!notifOpen) return;
  if (!e.target.closest?.('#notif-wrap')) closeNotifPopover();
});

window.addEventListener('keydown', (e) => {
  if (!store.get('auth')?.authenticated) return;
  if (e.key === 'Escape' && notifOpen) {
    closeNotifPopover();
    return;
  }
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    if (isTerminalFocused()) return;
    e.preventDefault();
    closeNotifPopover({ immediate: true });
    if (!hasOpenOverlay()) openCommandPalette();
    return;
  }
  const tag = (document.activeElement?.tagName || '').toLowerCase();
  if (tag === 'input' || tag === 'textarea' || tag === 'select' || document.activeElement?.isContentEditable || hasOpenOverlay()) return;

  if (e.key === '?') {
    e.preventDefault();
    openShortcutsModal();
    return;
  }
  if (chordPending) {
    chordPending = false;
    clearTimeout(chordTimer);
    const dest = CHORD_ROUTES[e.key.toLowerCase()];
    if (dest) {
      e.preventDefault();
      navigate(dest);
    }
    return;
  }
  if (e.key.toLowerCase() === 'g' && !e.metaKey && !e.ctrlKey && !e.altKey) {
    chordPending = true;
    chordTimer = setTimeout(() => { chordPending = false; }, 900);
  }
});

async function checkAuthAndBoot() {
  try {
    const auth = await keelAPI.authStatus();
    backendOffline = false;
    backendOfflineErr = null;
    store.set({ auth });
    setCSRF(auth.csrf_token);
  } catch (err) {
    toast(t('backendError', { msg: err.message }), 'error');
    renderOfflineScreen(err);
    return;
  }
  if (store.get('auth')?.authenticated) {
    mountShell();
    hydrateMeta();
    startEventsStream();
    startNotifPoller();
    loadActiveView();
  } else {
    renderAuthScreen();
  }
}

(async function boot() {
  applyTheme();
  syncLocale();
  router.start();
  await checkAuthAndBoot();
})();
