// Keel v1.0.1 Persistent Application Shell, Lazy Router, Command Palette & Shortcuts.
// Zero dependencies, strict CSP, zero shell wipes on nav/theme/lang changes.

import { keelAPI, setCSRF, setUnauthorizedHandler } from './api.js';
import { createT } from './i18n.js';
import { icon } from './icons.js';
import { createStore, createViewScope } from './core/store.js';
import { NAV_GROUPS, createRouter, parseRoute } from './core/router.js';
import {
  esc,
  asArray,
  setDOMLabels,
  openModal,
  confirmDialog,
  hasOpenOverlay,
  toast,
  withBusy,
  formatCountdown,
  bindCopyHandlers,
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
  l: 'logs',
  s: 'sites',
  c: 'containers',
  a: 'apps',
  d: 'databases',
  f: 'files',
  t: 'terminal',
  w: 'firewall',
  k: 'security',
  i: 'plans',
  b: 'automation',
};

function detectInitialLang() {
  const saved = safeStorageGet('keel_lang');
  if (saved === 'zh' || saved === 'en') return saved;
  const navLang = typeof navigator !== 'undefined' ? String(navigator.language || '') : '';
  if (!navLang) return 'zh';
  return navLang.toLowerCase().startsWith('zh') ? 'zh' : 'en';
}

const store = createStore({
  theme: safeStorageGet('keel_theme') || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'),
  lang: detectInitialLang(),
  sidebarCollapsed: safeStorageGet('keel_sidebar_collapsed') === '1',
  chartRange: safeStorageGet('keel_chart_range') || '1h',
  auth: { initialized: false, authenticated: false },
  route: parseRoute(location.hash),
  counts: {},
  deadman: { active: false },
  version: '',
});

let shellMounted = false;
let activeScope = null;
let navGeneration = 0;
let deadmanTimer = null;
let deadmanExpiresAt = 0;
let deadmanTotalSec = 60;
let chordPending = false;
let chordTimer = null;

function safeStorageGet(k) {
  try { return localStorage.getItem(k); } catch { return null; }
}
function safeStorageSet(k, v) {
  try { localStorage.setItem(k, v); } catch { /* ignore */ }
}

function t(key, params) {
  return createT(store.get('lang'))(key, params);
}

function syncLocale() {
  const lang = store.get('lang');
  document.documentElement.lang = lang === 'en' ? 'en' : 'zh-CN';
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
  const skip = document.querySelector('.skip-link');
  if (skip) skip.textContent = t('skipToContent');
}

function applyTheme() {
  const theme = store.get('theme');
  document.documentElement.dataset.theme = theme;
  safeStorageSet('keel_theme', theme);
  const btn = document.getElementById('btn-theme') || document.getElementById('auth-theme');
  if (btn) btn.innerHTML = icon(theme === 'dark' ? 'sun' : 'moon', 15);
}

function toggleTheme() {
  store.set({ theme: store.get('theme') === 'dark' ? 'light' : 'dark' });
  applyTheme();
}

let langSwitching = false;
function toggleLang() {
  if (langSwitching) return;
  langSwitching = true;
  try {
    const next = store.get('lang') === 'zh' ? 'en' : 'zh';
    store.set({ lang: next });
    safeStorageSet('keel_lang', next);
    syncLocale();
    if (shellMounted) {
      updateShellText();
      loadActiveView();
    } else {
      renderAuthScreen();
    }
  } finally {
    langSwitching = false;
  }
}

const router = createRouter({
  onChange: (next) => {
    store.set({ route: next });
    if (shellMounted) {
      updateActiveNav();
      loadActiveView();
    }
  },
});

function navigate(view, opts = {}) {
  closeMobileDrawer();
  router.navigate(view, opts);
}

function closeMobileDrawer() {
  document.getElementById('sidebar')?.classList.remove('open');
  document.getElementById('sidebar-scrim')?.classList.remove('open');
}

setUnauthorizedHandler(() => {
  if (!store.get('auth')?.authenticated) return;
  store.set({ auth: { ...store.get('auth'), authenticated: false } });
  setCSRF('');
  disposeActiveView();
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
        if (store.get('route').view === 'firewall') loadActiveView();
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
        if (store.get('route').view === 'firewall' || store.get('route').view === 'overview') loadActiveView();
      } catch (err) {
        toast(err.message, 'error');
      }
    })
  );

  slot.querySelector('#dm-rollback')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    const ok = await confirmDialog({ title: t('rollbackNow'), message: t('confirmDeleteIrreversible'), danger: true });
    if (!ok) return;
    withBusy(btn, async () => {
      try {
        await keelAPI.firewallRollback();
        setDeadman({ active: false });
        toast(t('deadmanRolledBack'), 'ok');
        if (store.get('route').view === 'firewall' || store.get('route').view === 'overview') loadActiveView();
      } catch (err) {
        toast(err.message, 'error');
      }
    });
  });

  deadmanTimer = setInterval(paint, 500);
  updateNavBadges();
}

// === Auth & First-Run Setup Screen ===
function renderAuthScreen() {
  const auth = store.get('auth') || {};
  const isSetup = !auth.initialized;
  const app = document.getElementById('app');
  app.className = 'auth-screen';
  const warn = auth.bind_warning
    ? `<div class="auth-warning">${icon('alertTriangle', 15)}<span>${esc(auth.bind_warning)}</span></div>`
    : '';
  const needSetupToken = isSetup && auth.setup_token_required;

  app.innerHTML = `<div class="auth-card">
    <div class="auth-brand">
      ${keelLogo(34)}
      <div><h1>Keel</h1><div class="text-xs subtle">${esc(t('brandTag'))}</div></div>
    </div>
    ${warn}
    <h2 class="auth-heading">${esc(isSetup ? t('setupTitle') : t('loginTitle'))}</h2>
    <p class="auth-sub">${esc(isSetup ? t('setupSub') : t('loginSub'))}</p>
    <form id="auth-form">
      <div class="field"><label for="au-user">${esc(t('username'))}</label><input class="input" id="au-user" autocomplete="username" value="${isSetup ? 'admin' : ''}" required /></div>
      <div class="field"><label for="au-pass">${esc(t('password'))}</label><input class="input" id="au-pass" type="password" autocomplete="${isSetup ? 'new-password' : 'current-password'}" ${isSetup ? 'minlength="8"' : ''} placeholder="${esc(isSetup ? t('passwordMinHint') : '')}" required /></div>
      ${isSetup ? `<div class="field"><label for="au-pass2">${esc(t('passwordConfirm'))}</label><input class="input" id="au-pass2" type="password" autocomplete="new-password" minlength="8" required /></div>` : `<div class="field"><label for="au-totp">${esc(t('totp'))}</label><input class="input mono" id="au-totp" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" /></div>`}
      ${needSetupToken ? `<div class="field"><label for="au-stoken">KEEL_SETUP_TOKEN</label><input class="input mono" id="au-stoken" autocomplete="off" required /></div>` : ''}
      <div class="field-error" id="au-err" hidden></div>
      <button class="btn btn-primary auth-submit" id="au-submit" type="submit">${esc(isSetup ? t('setupBtn') : t('loginBtn'))}</button>
    </form>
    <div class="auth-foot">
      <span>Apache-2.0 · Zero Lock-in</span>
      <div class="row gap-xs">
        <button type="button" class="btn btn-ghost btn-sm" id="auth-lang">${store.get('lang') === 'zh' ? 'EN' : '中文'}</button>
        <button type="button" class="btn btn-ghost btn-icon sm" id="auth-theme" aria-label="Toggle theme">${icon(store.get('theme') === 'dark' ? 'sun' : 'moon', 15)}</button>
      </div>
    </div>
  </div>`;

  app.querySelector('#auth-lang')?.addEventListener('click', toggleLang);
  app.querySelector('#auth-theme')?.addEventListener('click', toggleTheme);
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
        loadActiveView();
      } catch (err) {
        errEl.textContent = err.message;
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
  const app = document.getElementById('app');
  const collapsed = store.get('sidebarCollapsed');
  app.className = `shell${collapsed ? ' is-collapsed' : ''}`;
  app.innerHTML = `
    <div class="sidebar-scrim" id="sidebar-scrim"></div>
    <aside class="sidebar" id="sidebar" aria-label="Navigation">
      <div class="brand">
        ${keelLogo(24)}
        <div class="brand-text">
          <div class="brand-name">Keel</div>
          <div class="brand-tag" id="brand-tag">${esc(t('brandTag'))}</div>
        </div>
        <button type="button" class="btn btn-ghost btn-icon sm sidebar-collapse-btn" id="btn-collapse" title="${esc(t(collapsed ? 'expandSidebar' : 'collapseSidebar'))}" aria-label="${esc(t(collapsed ? 'expandSidebar' : 'collapseSidebar'))}">${icon('sidebar', 14)}</button>
      </div>
      <nav class="nav" id="sidebar-nav">${buildNavHTML()}</nav>
      <div class="sidebar-foot">
        <span class="mono truncate sidebar-user">${esc(store.get('auth')?.user || 'admin')}</span>
        <button type="button" class="btn btn-ghost btn-sm" id="btn-logout" title="${esc(t('logout'))}">${icon('logout', 14)}<span class="nav-label">${esc(t('logout'))}</span></button>
      </div>
    </aside>
    <div class="main-col">
      <header class="topbar">
        <button type="button" class="btn btn-ghost btn-icon sm menu-toggle" id="btn-menu" aria-label="Menu">${icon('menu', 18)}</button>
        <span class="topbar-brand-mini">${keelLogo(22)}</span>
        <div class="topbar-breadcrumb">
          <h1 class="topbar-title" id="topbar-title">${esc(t('nav_' + store.get('route').view))}</h1>
          <span class="topbar-sub" id="topbar-sub"></span>
        </div>
        <div class="topbar-spacer"></div>
        <button type="button" class="cmdk-trigger" id="btn-cmdk">${icon('search', 13)}<span class="cmdk-label" id="cmdk-label">${esc(t('searchCmd'))}</span><span class="kbd">⌘K</span></button>
        <button type="button" class="btn btn-ghost btn-sm" id="btn-lang">${store.get('lang') === 'zh' ? 'EN' : '中文'}</button>
        <button type="button" class="btn btn-ghost btn-icon sm" id="btn-theme" aria-label="Toggle theme">${icon(store.get('theme') === 'dark' ? 'sun' : 'moon', 15)}</button>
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
  });
  app.querySelector('#sidebar-nav')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-nav]');
    if (btn) navigate(btn.dataset.nav);
  });
  app.querySelector('#btn-cmdk')?.addEventListener('click', openCommandPalette);
  app.querySelector('#btn-lang')?.addEventListener('click', toggleLang);
  app.querySelector('#btn-theme')?.addEventListener('click', toggleTheme);
  app.querySelector('#btn-logout')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        await keelAPI.logout();
      } catch { /* clear local session regardless */ }
      clearDeadmanTimer();
      disposeActiveView();
      setCSRF('');
      store.set({ auth: { initialized: true, authenticated: false }, deadman: { active: false } });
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
    const cLbl = t(store.get('sidebarCollapsed') ? 'expandSidebar' : 'collapseSidebar');
    colBtn.title = cLbl;
    colBtn.setAttribute('aria-label', cLbl);
  }
}

async function hydrateMeta() {
  try {
    const ov = await keelAPI.overview();
    if (!ov) return;
    store.set({ counts: ov.counts || {}, version: ov.version || store.get('version') });
    if (ov.deadman) setDeadman(ov.deadman);
    updateNavBadges();
  } catch { /* non-fatal on boot; active view handles errors */ }
}

function updateActiveNav() {
  const cur = store.get('route').view;
  document.querySelectorAll('[data-nav]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.nav === cur);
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
  const planTotal = (Number(counts.pending_plans) || 0) + (Number(counts.drift) || 0);
  setBadge('plans', planTotal > 0 ? planTotal : 0, 'warn');
  setBadge('firewall', dm.active ? '!' : 0, 'danger');
  setBadge('alerts', Number(counts.active_alerts) > 0 ? counts.active_alerts : 0, 'danger');
  const sub = document.getElementById('topbar-sub');
  if (sub && store.get('version')) sub.textContent = `v${store.get('version')}`;
}

async function loadActiveView() {
  const root = document.getElementById('view-root');
  if (!root) return;
  const route = store.get('route');
  const myGen = ++navGeneration;
  disposeActiveView();
  activeScope = createViewScope();
  root.innerHTML = skeletonView(route.view === 'overview' ? 'cards' : 'table');

  const ctx = {
    t,
    store,
    route,
    scope: activeScope,
    navigate,
    refresh: () => loadActiveView(),
    setDeadman,
    updateMeta: (patch) => {
      if (patch?.counts) store.set({ counts: patch.counts });
      if (patch?.version) store.set({ version: patch.version });
      if (patch?.deadman) setDeadman(patch.deadman);
      updateNavBadges();
    },
    lang: () => store.get('lang'),
  };

  try {
    const loader = VIEW_LOADERS[route.view] || VIEW_LOADERS.overview;
    const mod = await loader();
    if (myGen !== navGeneration || activeScope.signal.aborted) return;
    await mod.mount(root, ctx);
    if (myGen !== navGeneration) return;
    bindCopyHandlers(root);
    bindDiffControls(root);
  } catch (err) {
    if (err?.name === 'AbortError' || myGen !== navGeneration) return;
    root.innerHTML = errorCard({ message: err.message, code: err.code, retryLabel: t('retry') });
    root.querySelector('[data-retry-view]')?.addEventListener('click', () => loadActiveView());
  }
}

// === Global ⌘K Command Palette (keyboard arrows + live /api/v1/search) ===
function openCommandPalette() {
  const baseItems = [
    ...NAV_GROUPS.flatMap((g) =>
      g.items.map((id) => ({ group: t(g.key), label: t('nav_' + id), keywords: id, icon: id, run: () => navigate(id) }))
    ),
    { group: t('groupControl'), label: t(store.get('theme') === 'dark' ? 'toggleThemeLight' : 'toggleThemeDark'), keywords: 'theme dark light', icon: 'sun', run: toggleTheme },
    { group: t('groupControl'), label: store.get('lang') === 'zh' ? 'English' : '中文', keywords: 'language i18n zh en', icon: 'sites', run: toggleLang },
  ];

  let items = [...baseItems];
  let activeIdx = 0;
  let searchTimer = null;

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
        const q = inp.value.trim();
        if (q.length < 2) {
          items = [...baseItems];
          render();
          return;
        }
        searchTimer = setTimeout(async () => {
          try {
            const hits = asArray(await keelAPI.search(q));
            const remote = hits.map((h) => ({
              group: h.kind || h.category || 'Search',
              label: h.title || h.label || h.name,
              keywords: `${h.kind || ''} ${h.subtitle || ''} ${h.title || ''}`,
              icon: h.kind === 'site' ? 'sites' : h.kind === 'stack' ? 'containers' : h.kind === 'plan' ? 'plans' : h.kind === 'file' ? 'file' : 'search',
              run: () => {
                const parsed = parseRoute(h.route || '#/overview');
                navigate(parsed.view, { id: parsed.id, params: parsed.params });
              },
            }));
            items = [...baseItems, ...remote];
            render();
          } catch { /* fallback to base items silently */ }
        }, 160);
      });

      render();
    },
    onClose: () => clearTimeout(searchTimer),
  });
}

function openShortcutsModal() {
  const rows = [
    ['⌘K / Ctrl+K', t('searchCmd')],
    ['g o', t('nav_overview')],
    ['g p', t('nav_processes')],
    ['g l', t('nav_logs')],
    ['g s', t('nav_sites')],
    ['g c', t('nav_containers')],
    ['g a', t('nav_apps')],
    ['g f', t('nav_files')],
    ['g t', t('nav_terminal')],
    ['g w', t('nav_firewall')],
    ['g i', t('nav_plans')],
    ['g b', t('nav_automation')],
    ['Escape', t('close')],
  ];
  openModal({
    title: t('shortcutsTitle'),
    size: 'sm',
    bodyHTML: `<div class="table-wrap"><table><tbody>${rows.map(([k, l]) => `<tr><td><span class="kbd">${esc(k)}</span></td><td>${esc(l)}</td></tr>`).join('')}</tbody></table></div>`,
  });
}

window.addEventListener('keydown', (e) => {
  if (!store.get('auth')?.authenticated) return;
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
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

(async function boot() {
  applyTheme();
  syncLocale();
  router.start();
  try {
    const auth = await keelAPI.authStatus();
    store.set({ auth });
    setCSRF(auth.csrf_token);
  } catch (err) {
    toast(t('backendError', { msg: err.message }), 'error');
  }
  if (store.get('auth')?.authenticated) {
    mountShell();
    hydrateMeta();
    loadActiveView();
  } else {
    renderAuthScreen();
  }
})();
